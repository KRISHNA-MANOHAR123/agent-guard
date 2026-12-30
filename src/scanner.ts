import { parseUnifiedDiff } from "./diff.js";
import { matchesAnyGlob } from "./glob.js";
import { isDocFile, isTestFile, LINE_RULES, redactSecret } from "./rules.js";
import {
  type AgentGuardConfig,
  type Category,
  type FailThreshold,
  type Finding,
  type ScanResult,
  type Severity,
  SEVERITY_RANK,
} from "./types.js";

function shouldFail(findings: Finding[], failOn: FailThreshold): boolean {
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
 * Scans unified git diff text against all enabled agent-guard rules and scope limits.
 */
export function scanDiff(diffText: string, config: AgentGuardConfig): ScanResult {
  const disabled = new Set(config.disabledRules);
  const files = parseUnifiedDiff(diffText).filter(
    (file) => file.path && !matchesAnyGlob(file.path, config.ignore)
  );

  const findings: Finding[] = [];
  let totalAdded = 0;
  let totalDeleted = 0;

  for (const file of files) {
    totalAdded += file.addedLines;
    totalDeleted += file.deletedLines;

    // Scope: protected paths check
    if (
      !disabled.has("scope/protected-path") &&
      matchesAnyGlob(file.path, config.protectedPaths)
    ) {
      findings.push({
        ruleId: "scope/protected-path",
        severity: "medium",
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

    if (file.isBinary || file.status === "deleted") {
      continue;
    }

    const testFile = isTestFile(file.path);
    const docFile = isDocFile(file.path);

    for (const line of file.lines) {
      if (line.type !== "add") continue;
      const lineNum = line.newLine ?? 1;

      for (const rule of LINE_RULES) {
        if (disabled.has(rule.id)) continue;
        if (rule.skipTests && testFile) continue;
        if (rule.skipDocs && docFile) continue;

        const match = rule.pattern.exec(line.content);
        if (!match) continue;

        const snippetRaw = rule.redact ? redactSecret(line.content, match) : line.content;
        const snippet = snippetRaw.trim().slice(0, 120);

        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          category: rule.category,
          file: file.path,
          line: lineNum,
          message: rule.message,
          snippet,
          suggestion: rule.suggestion,
        });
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

  return {
    passed: !shouldFail(findings, config.failOn),
    failOn: config.failOn,
    summary: {
      filesScanned: files.length,
      addedLines: totalAdded,
      deletedLines: totalDeleted,
      totalFindings: findings.length,
      bySeverity,
      byCategory,
    },
    findings,
  };
}
