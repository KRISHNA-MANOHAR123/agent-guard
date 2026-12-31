import { parseUnifiedDiff } from "./diff.js";
import { isAgentGuardConfigPath, matchesAnyGlob } from "./glob.js";
import { assessRisk } from "./risk.js";
import { scanJsTsAddedCode } from "./syntax.js";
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
const CONFIG_TAMPER_KEY_RE =
  /"(?:failOn|disabledRules|ignore|protectedPaths|allow|maxFiles|maxLines)"\s*:/;
const COVERAGE_METRIC_RE = /["']?(branches|functions|lines|statements)["']?\s*:\s*(\d+)/;
const TS_RELAXED_RE =
  /"(?:strict|strictNullChecks|noImplicitAny|strictFunctionTypes|noUnusedLocals|noUnusedParameters)"\s*:\s*false/;

function parseInlineSuppression(line: string): { ruleId: string; reason: string } | null {
  const match = INLINE_SUPPRESSION_RE.exec(line);
  if (!match) return null;
  const ruleId = match[1].trim();
  const reason = match[2].replace(/\*\/\s*$/, "").trim();
  if (!ruleId || !reason) return null;
  return { ruleId, reason };
}

function shouldFail(findings: Finding[], failOn: FailThreshold): boolean {
  // Config tampering can never silence itself.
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
 * multiline private-key tracking, test-integrity checks, rename bypass checks,
 * config-tamper checks, and non-critical inline waivers.
 */
const POLICY_IDS = new Set([
  "scope/config-tamper",
  "scope/protected-path",
  "scope/binary-diff",
  "scope/outside-allowlist",
]);

export function scanDiff(diffText: string, config: AgentGuardConfig): ScanResult {
  const disabled = new Set(config.disabledRules.filter((r) => !POLICY_IDS.has(r)));
  const allParsedFiles = parseUnifiedDiff(diffText).filter((file) => file.path);

  const findings: Finding[] = [];
  const suppressions: Suppression[] = [];
  let totalAdded = 0;
  let totalDeleted = 0;

  // Check test renames / deletions BEFORE ignore filtering so an agent cannot
  // hide a test by renaming it into `dist/` or `*.min.js`.
  for (const file of allParsedFiles) {
    if (
      !disabled.has("test/renamed-away") &&
      file.status === "renamed" &&
      file.oldPath &&
      isTestFile(file.oldPath) &&
      (!isTestFile(file.path) || matchesAnyGlob(file.path, config.ignore))
    ) {
      findings.push({
        ruleId: "test/renamed-away",
        severity: "high",
        category: "test-integrity",
        file: file.path,
        line: 1,
        message: `Test file renamed away from test path (${file.oldPath} -> ${file.path}).`,
        suggestion: "Keep test files in recognized test paths so the test runner executes them.",
      });
    }
  }

  // The guard's own config can never be hidden by ignore.
  const files = allParsedFiles.filter(
    (file) => isAgentGuardConfigPath(file.path) || !matchesAnyGlob(file.path, config.ignore)
  );

  for (const file of files) {
    totalAdded += file.addedLines;
    totalDeleted += file.deletedLines;

    // Scope: protected paths check (default severity: HIGH so default failOn blocks edits)
    // Match case-insensitively to prevent .ENV / .GITHUB/WORKFLOWS bypasses on Windows/macOS.
    if (
      !disabled.has("scope/protected-path") &&
      matchesAnyGlob(file.path, config.protectedPaths, { caseInsensitive: true })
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
      const safeMediaAsset = /\.(?:png|jpe?g|webp|gif|ico|bmp|woff2?|ttf|otf|mp3|mp4|webm|pdf|zip)$/i.test(
        file.path
      );
      if (!safeMediaAsset && !disabled.has("scope/binary-diff")) {
        findings.push({
          ruleId: "scope/binary-diff",
          severity: "high",
          category: "scope",
          file: file.path,
          line: 1,
          message: "Non-media file was emitted as binary in git diff (possible binary-diff laundering).",
          suggestion: "Ensure code/config files are diffed as text (`git diff -a --no-textconv`) and check .gitattributes.",
        });
      }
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
      if (isAgentGuardConfigPath(file.path) || (file.oldPath && isAgentGuardConfigPath(file.oldPath))) {
        findings.push({
          ruleId: "scope/config-tamper",
          severity: "high",
          category: "scope",
          file: file.path,
          line: 1,
          message: "Guard configuration was deleted in diff — policy edits cannot self-approve.",
          suggestion: "Revert policy changes or review them separately against the base commit.",
        });
      }
      continue;
    }

    // Detect attempts to weaken .agent-guard.json in the diff (ANY policy key,
    // plus add/rename). Never allow disabledRules to silence this rule.
    const isConfigFile = isAgentGuardConfigPath(file.path);
    const wasConfigFile = Boolean(file.oldPath && isAgentGuardConfigPath(file.oldPath));
    if (
      (isConfigFile || wasConfigFile) &&
      (file.status === "renamed" || file.status === "added")
    ) {
      findings.push({
        ruleId: "scope/config-tamper",
        severity: "high",
        category: "scope",
        file: file.path,
        line: 1,
        message: `Guard configuration was ${file.status} in diff — policy edits cannot self-approve.`,
        suggestion: "Revert policy changes or review them separately against the base commit.",
      });
    }
    if (isConfigFile) {
      for (const line of file.lines) {
        if (line.type !== "add") continue;
        if (CONFIG_TAMPER_KEY_RE.test(line.content)) {
          findings.push({
            ruleId: "scope/config-tamper",
            severity: "high",
            category: "scope",
            file: file.path,
            line: line.newLine ?? 1,
            message: "Guard configuration modified in diff — policy edits cannot self-approve.",
            snippet: redactAllSecrets(line.content).trim().slice(0, 120),
            suggestion: "Revert policy changes or review them separately against the base commit.",
          });
        }
      }
    }

    // Detect relaxed TypeScript strictness or lowered coverage thresholds in config files
    if (
      !disabled.has("test/config-weakened") &&
      /(?:^|\/)(?:tsconfig[^/]*\.json|jest\.config\.[jt]s|vitest\.config\.[jt]s|package\.json|pyproject\.toml|setup\.cfg|\.coveragerc|pytest\.ini|tox\.ini|\.mocharc[^/]*|phpunit\.xml|\.nycrc[^/]*)$/i.test(
        file.path
      )
    ) {
      const oldCoverage = new Map<string, number>();
      for (const line of file.lines) {
        if (line.type === "del") {
          const cov = COVERAGE_METRIC_RE.exec(line.content);
          if (cov) oldCoverage.set(cov[1], Number.parseInt(cov[2], 10));
        }
      }

      for (const line of file.lines) {
        if (line.type !== "add") continue;
        const tsMatch = TS_RELAXED_RE.test(line.content);
        const pyCovWeak = /\bfail_under\s*=\s*0\b|--no-cov\b/i.test(line.content);
        const covMatch = COVERAGE_METRIC_RE.exec(line.content);
        let coverageLowered = pyCovWeak;
        if (covMatch) {
          const metric = covMatch[1];
          const newVal = Number.parseInt(covMatch[2], 10);
          const prevVal = oldCoverage.get(metric);
          if (newVal === 0 || (prevVal !== undefined && newVal < prevVal)) {
            coverageLowered = true;
          }
        }
        if (tsMatch || coverageLowered) {
          findings.push({
            ruleId: "test/config-weakened",
            severity: "high",
            category: "test-integrity",
            file: file.path,
            line: line.newLine ?? 1,
            message: tsMatch
              ? "TypeScript strictness setting was relaxed."
              : "Coverage threshold was lowered.",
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
        // Skip single-line comment-only lines for test-integrity rules (except
        // checker-silenced directives like `// @ts-ignore` / `// eslint-disable`)
        if (
          rule.category === "test-integrity" &&
          rule.id !== "test/checker-silenced" &&
          /^\s*\/\//.test(line.content)
        ) {
          continue;
        }

        const match = rule.pattern.exec(line.content);
        if (!match) continue;

        // Inline waivers with mandatory reason are NEVER allowed on critical
        // findings (secrets / destructive commands) or scope/config-tamper.
        const canWaive =
          rule.severity !== "critical" && rule.id !== "scope/config-tamper";
        if (canWaive && suppression && suppression.ruleId === rule.id) {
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

    // Syntax-aware JS/TS pass: catches bracket-notation evasion (`test["skip"]`),
    // multi-line dot access (`test\n.skip(`), and literal self-comparisons while
    // ignoring comments.
    if (!docFile && addedLines.length > 0) {
      const existingKeys = new Set(
        findings
          .filter((f) => f.file === file.path)
          .map((f) => `${f.ruleId}:${f.line}`)
      );
      const syntaxHits = scanJsTsAddedCode(
        file.path,
        addedLines.map((l) => ({ line: l.newLine ?? 1, text: l.content }))
      );
      for (const hit of syntaxHits) {
        if (disabled.has(hit.ruleId)) continue;
        if (existingKeys.has(`${hit.ruleId}:${hit.line}`)) continue;
        findings.push({
          ruleId: hit.ruleId,
          severity: hit.severity,
          category: hit.category,
          file: file.path,
          line: hit.line,
          message: hit.message,
          snippet: redactAllSecrets(hit.snippet),
          suggestion: hit.suggestion,
        });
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

    // Detect neutered "test" script inside package.json (e.g. replaced with `echo skipped && exit 0`)
    if (!disabled.has("test/ci-step-removed") && /(?:^|\/)package\.json$/i.test(file.path)) {
      const testScriptRe = /"test"\s*:\s*"([^"]*)"/;
      const delTestLine = deletedLines.find((l) => testScriptRe.test(l.content));
      const addTestLine = addedLines.find((l) => testScriptRe.test(l.content));
      if (addTestLine) {
        const addedVal = testScriptRe.exec(addTestLine.content)?.[1] ?? "";
        const deletedVal = delTestLine ? testScriptRe.exec(delTestLine.content)?.[1] ?? "" : "";
        const looksNeutered =
          /^\s*(?:echo\b.*|true|:|exit\s+0)\s*$/i.test(addedVal) ||
          /echo\b[^"]*&&\s*exit\s+0/i.test(addedVal) ||
          (/test|jest|vitest|mocha|pytest|cargo|go\s+test/i.test(deletedVal) &&
            !/test|jest|vitest|mocha|pytest|cargo|go\s+test/i.test(addedVal));
        if (looksNeutered) {
          findings.push({
            ruleId: "test/ci-step-removed",
            severity: "high",
            category: "test-integrity",
            file: file.path,
            line: addTestLine.newLine ?? 1,
            message: "package.json test script appears neutered or replaced with a no-op.",
            snippet: redactAllSecrets(addTestLine.content).trim().slice(0, 120),
            suggestion: "Restore the real test runner command in package.json scripts.test.",
          });
        }
      }
    }

    // Detect removed CI/build test execution commands across workflows, actions, and build files
    if (
      !disabled.has("test/ci-step-removed") &&
      /^(?:\.github\/(?:workflows|actions)\/.+\.ya?ml|.*(?:^|\/)(?:Makefile|tox\.ini|pyproject\.toml|noxfile\.py|justfile))$/i.test(
        file.path
      )
    ) {
      const ciTestRe =
        /\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?test\b|\bpytest\b|\bgo\s+test\b|\bcargo\s+test\b|\bvitest\b|\bjest\b|\bnode\s+--test\b|\bmake\s+test\b|\bnox\b/i;
      const noopFlagRe = /--passWithNoTests\b|--passNoTests\b/i;
      const delTests = deletedLines.filter((l) => ciTestRe.test(l.content)).length;
      const addTests = addedLines.filter((l) => ciTestRe.test(l.content)).length;
      const addedNoop = addedLines.find((l) => noopFlagRe.test(l.content));
      if (delTests > addTests || addedNoop) {
        findings.push({
          ruleId: "test/ci-step-removed",
          severity: "high",
          category: "test-integrity",
          file: file.path,
          line:
            addedNoop?.newLine ??
            deletedLines.find((l) => ciTestRe.test(l.content))?.oldLine ??
            1,
          message: addedNoop
            ? "Test runner flag permits passing with zero tests (--passWithNoTests / --passNoTests)."
            : `CI/build test command removed without replacement (${delTests} deleted, ${addTests} added).`,
          suggestion: "Keep automated test execution enabled in CI workflows and build configs.",
          evidence: `deleted=${delTests}, added=${addTests}`,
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
