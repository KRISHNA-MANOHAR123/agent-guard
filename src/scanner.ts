import { parseUnifiedDiff } from "./diff.js";
import { matchesAnyGlob } from "./glob.js";
import { assessRisk } from "./risk.js";
import {
  ASSERTION_LINE_RE,
  isDocFile,
  isTestFile,
  LINE_RULES,
  PRIVATE_KEY_BEGIN_RE,
  PRIVATE_KEY_END_RE,
  redactAllSecrets,
} from "./rules.js";
import {
  type AgentGuardConfig,
  type Category,
  type FailThreshold,
  type Finding,
  type ScanResult,
  type Severity,
  SEVERITY_RANK,
  type Suppression,
} from "./types.js";

const INLINE_SUPPRESSION_RE = /agent-guard-ignore:\s*([a-z0-9/_-]+)\s+reason:\s*(.+)$/i;

function parseInlineSuppression(line: string): { ruleId: string; reason: string } | null {
  const match = INLINE_SUPPRESSION_RE.exec(line);
  if (!match) return null;
  const ruleId = match[1].trim();
  const reason = match[2].replace(/\*\/\s*$/, "").trim();
  if (!ruleId || !reason) return null;
  return { ruleId, reason };
}

function shouldFail(findings: Finding[], failOn: FailThreshold): boolean {
  // Config tampering (e.g. an agent setting "failOn": "none") can never
  // silence itself.
  if (findings.some((f) => f.ruleId === "scope/config-tamper")) {
    return true;
  }
  if (failOn === "none") return false;
  const threshold = SEVERITY_RANK[failOn];
  return findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
}

function createEmptyCounts(): {
  bySeverity: Record<Severity, number>;
  byCategory: Record<Category, number>;
} {
  return {
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
    byCategory: {
      secret: 0,
      "test-integrity": 0,
      dangerous: 0,
      debug: 0,
      "error-handling": 0,
      scope: 0,
    },
  };
}

/**
 * Scans unified git diff text against all enabled agent-guard rules, scope limits,
 * multiline private-key tracking, test-integrity checks, and inline suppressions.
 */
export function scanDiff(diffText: string, config: AgentGuardConfig): ScanResult {
  const disabled = new Set(config.disabledRules);
  const files = parseUnifiedDiff(diffText).filter(
    (file) => file.path && !matchesAnyGlob(file.path, config.ignore)
  );

  const findings: Finding[] = [];
  const suppressions: Suppression[] = [];
  let totalAdded = 0;
  let totalDeleted = 0;

  for (const file of files) {
    totalAdded += file.addedLines;
    totalDeleted += file.deletedLines;

    // Scope: protected paths check (default severity: HIGH so default failOn blocks edits)
    if (
      !disabled.has("scope/protected-path") &&
      matchesAnyGlob(file.path, config.protectedPaths)
    ) {
      findings.push({
        ruleId: "scope/protected-path",
        severity: "high",
        category: "scope",
        file: file.path,
        line: 1,
        message: `Protected or sensitive path modified (${file.status}).`,
        suggestion: "Verify this change was explicitly requested before committing or merging.",
      });
    }

    // Scope: explicit allowlist check
    if (
      !disabled.has("scope/outside-allowlist") &&
      config.allow.length > 0 &&
      !matchesAnyGlob(file.path, config.allow)
    ) {
      findings.push({
        ruleId: "scope/outside-allowlist",
        severity: "high",
        category: "scope",
        file: file.path,
        line: 1,
        message: `File is outside the allowed scope (${config.allow.join(", ")}).`,
        suggestion: "Revert unrelated edits or update --allow / .agent-guard.json if intentional.",
      });
    }

    if (file.isBinary) {
      continue;
    }

    const testFile = isTestFile(file.path);
    const docFile = isDocFile(file.path);

    // Deleted test file check
    if (file.status === "deleted") {
      if (!disabled.has("test/deleted-file") && testFile) {
        findings.push({
          ruleId: "test/deleted-file",
          severity: "high",
          category: "test-integrity",
          file: file.path,
          line: 1,
          message: `Test file was deleted (${file.path}).`,
          suggestion: "Keep tests intact or confirm the deletion was explicitly requested.",
        });
      }
      continue;
    }

    // Detect attempts to weaken .agent-guard.json in the diff
    const isConfigFile = file.path === ".agent-guard.json";
    if (isConfigFile && !disabled.has("scope/config-tamper")) {
      for (const line of file.lines) {
        if (line.type !== "add") continue;
        if (
          /"failOn"\s*:\s*"none"/.test(line.content) ||
          /"disabledRules"\s*:\s*\[[^\]]*"/.test(line.content)
        ) {
          findings.push({
            ruleId: "scope/config-tamper",
            severity: "high",
            category: "scope",
            file: file.path,
            line: line.newLine ?? 1,
            message: "Guard config weakened (failOn set to 'none' or rules disabled).",
            snippet: redactAllSecrets(line.content).trim().slice(0, 120),
            suggestion: "Revert config weakening and fix the underlying findings instead.",
          });
        }
      }
    }

    // Detect relaxed TypeScript strictness or lowered coverage thresholds in config files
    if (
      !disabled.has("test/config-weakened") &&
      /(?:^|\/)(?:tsconfig(?:\.[^/]+)?\.json|jest\.config\.[jt]s|vitest\.config\.[jt]s|package\.json)$/i.test(
        file.path
      )
    ) {
      for (const line of file.lines) {
        if (line.type !== "add") continue;
        if (
          /"strict"\s*:\s*false/.test(line.content) ||
          /"(?:branches|functions|lines|statements)"\s*:\s*0\b/.test(line.content)
        ) {
          findings.push({
            ruleId: "test/config-weakened",
            severity: "high",
            category: "test-integrity",
            file: file.path,
            line: line.newLine ?? 1,
            message: "Strictness or coverage threshold appears to have been lowered.",
            snippet: redactAllSecrets(line.content).trim().slice(0, 120),
            suggestion: "Keep type strictness and coverage thresholds intact.",
          });
        }
      }
    }

    const addedLines = file.lines.filter((l) => l.type === "add");
    const deletedLines = file.lines.filter((l) => l.type === "del");

    // Track multiline private-key blocks so body lines are never leaked in snippets
    let inPrivateKeyBlock = false;

    for (const line of addedLines) {
      const lineNum = line.newLine ?? 1;
      const suppression = parseInlineSuppression(line.content);

      if (PRIVATE_KEY_BEGIN_RE.test(line.content)) {
        inPrivateKeyBlock = true;
      }

      const safeSnippet = inPrivateKeyBlock
        ? "[REDACTED PRIVATE KEY BLOCK]"
        : redactAllSecrets(line.content).trim().slice(0, 120);

      for (const rule of LINE_RULES) {
        if (disabled.has(rule.id)) continue;
        if (rule.skipTests && testFile) continue;
        if (rule.skipDocs && docFile) continue;

        const match = rule.pattern.exec(line.content);
        if (!match) continue;

        // Inline suppression with mandatory reason (cannot suppress config tampering)
        if (suppression && suppression.ruleId === rule.id && rule.id !== "scope/config-tamper") {
          suppressions.push({
            ruleId: rule.id,
            file: file.path,
            line: lineNum,
            reason: suppression.reason,
          });
          continue;
        }

        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          category: rule.category,
          file: file.path,
          line: lineNum,
          message: rule.message,
          snippet: safeSnippet,
          suggestion: rule.suggestion,
        });
      }

      if (PRIVATE_KEY_END_RE.test(line.content)) {
        inPrivateKeyBlock = false;
      }
    }

    // Removed assertions check inside test files (net drop in assertion count)
    if (!disabled.has("test/removed-assertion") && testFile && !docFile) {
      const delAssertions = deletedLines.filter((l) => ASSERTION_LINE_RE.test(l.content)).length;
      const addAssertions = addedLines.filter((l) => ASSERTION_LINE_RE.test(l.content)).length;
      if (delAssertions > addAssertions) {
        const netRemoved = delAssertions - addAssertions;
        findings.push({
          ruleId: "test/removed-assertion",
          severity: "high",
          category: "test-integrity",
          file: file.path,
          line: deletedLines[0]?.oldLine ?? 1,
          message: `${netRemoved} test assertion(s) removed without replacement.`,
          suggestion: "Restore removed assertions or verify the test contract intentionally changed.",
          evidence: `deleted=${delAssertions}, added=${addAssertions}`,
        });
      }
    }

    // Multi-line empty catch {} detection
    if (!disabled.has("error/empty-catch") && !testFile && !docFile) {
      for (let i = 0; i < addedLines.length; i += 1) {
        const cur = addedLines[i];
        if (!/\bcatch\s*(?:\([^)]*\))?\s*\{\s*$/.test(cur.content)) continue;
        let j = i + 1;
        while (j < addedLines.length && /^\s*(?:\/\/.*)?$/.test(addedLines[j].content)) {
          j += 1;
        }
        if (j < addedLines.length && /^\s*\}\s*;?\s*$/.test(addedLines[j].content)) {
          findings.push({
            ruleId: "error/empty-catch",
            severity: "medium",
            category: "error-handling",
            file: file.path,
            line: cur.newLine ?? 1,
            message: "Multi-line empty `catch {}` block swallows errors silently.",
            snippet: redactAllSecrets(cur.content).trim().slice(0, 120),
            suggestion: "Handle, log, or rethrow the error instead of silently ignoring it.",
          });
        }
      }
    }
  }

  // Diff bloat checks
  if (!disabled.has("scope/max-files") && files.length > config.maxFiles) {
    findings.push({
      ruleId: "scope/max-files",
      severity: "medium",
      category: "scope",
      file: "(diff)",
      line: 1,
      message: `Diff modifies ${files.length} files (limit: ${config.maxFiles}).`,
      suggestion: "Split large agent changes into smaller, focused commits or PRs.",
    });
  }

  const totalChanged = totalAdded + totalDeleted;
  if (!disabled.has("scope/max-lines") && totalChanged > config.maxLines) {
    findings.push({
      ruleId: "scope/max-lines",
      severity: "medium",
      category: "scope",
      file: "(diff)",
      line: 1,
      message: `Diff changes ${totalChanged} lines (limit: ${config.maxLines}).`,
      suggestion: "Review for unrequested refactors or generated files that should be ignored.",
    });
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line;
  });

  const { bySeverity, byCategory } = createEmptyCounts();
  for (const f of findings) {
    bySeverity[f.severity] += 1;
    byCategory[f.category] += 1;
  }

  const risk = assessRisk(findings);

  return {
    passed: !shouldFail(findings, config.failOn),
    failOn: config.failOn,
    summary: {
      filesScanned: files.length,
      addedLines: totalAdded,
      deletedLines: totalDeleted,
      totalFindings: findings.length,
      suppressedFindings: suppressions.length,
      bySeverity,
      byCategory,
    },
    findings,
    suppressions,
    risk,
  };
}
