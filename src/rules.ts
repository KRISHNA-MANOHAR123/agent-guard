import type { Category, Severity } from "./types.js";

export interface LineRule {
  id: string;
  severity: Severity;
  category: Category;
  pattern: RegExp;
  message: string;
  suggestion: string;
  redact?: boolean;
  skipTests?: boolean;
  skipDocs?: boolean;
}

const TEST_FILE_RE =
  /(^|\/)(__tests__|tests?|spec|specs)\/|\.(test|spec)\.[jt]sx?$|_test\.go$|test_.*\.py$|_test\.py$/i;
const DOC_FILE_RE = /\.(md|mdx|rst|txt)$/i;

export function isTestFile(filePath: string): boolean {
  return TEST_FILE_RE.test(filePath.replace(/\\/g, "/"));
}

export function isDocFile(filePath: string): boolean {
  return DOC_FILE_RE.test(filePath);
}

/**
 * Redacts matched secret material so agent-guard never prints raw credentials.
 */
export function redactSecret(line: string, match: RegExpExecArray): string {
  const secret = match[0];
  if (secret.length <= 8) {
    return line.replace(secret, "[REDACTED]");
  }
  const masked = `${secret.slice(0, 4)}***${secret.slice(-2)}`;
  return line.replace(secret, masked);
}

export const LINE_RULES: LineRule[] = [
  // --- Secrets (critical) ---
  {
    id: "secret/openai-key",
    severity: "critical",
    category: "secret",
    pattern: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/,
    message: "Possible OpenAI API key detected in added code.",
    suggestion: "Remove the key, rotate it immediately, and load it from an environment variable.",
    redact: true,
  },
  {
    id: "secret/anthropic-key",
    severity: "critical",
    category: "secret",
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/,
    message: "Possible Anthropic API key detected in added code.",
    suggestion: "Remove the key, rotate it immediately, and read it from an environment variable.",
    redact: true,
  },
  {
    id: "secret/github-token",
    severity: "critical",
    category: "secret",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/,
    message: "Possible GitHub personal access token detected in added code.",
    suggestion: "Revoke the token in GitHub Settings and use GITHUB_TOKEN or repository secrets.",
    redact: true,
  },
  {
    id: "secret/aws-access-key",
    severity: "critical",
    category: "secret",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    message: "Possible AWS access key ID detected in added code.",
    suggestion: "Remove and rotate the AWS key; use IAM roles or environment variables.",
    redact: true,
  },
  {
    id: "secret/stripe-live-key",
    severity: "critical",
    category: "secret",
    pattern: /\b(?:sk_live_|rk_live_)[A-Za-z0-9]{16,}\b/,
    message: "Possible Stripe live API key detected in added code.",
    suggestion: "Revoke this live key in the Stripe dashboard and use a secret store.",
    redact: true,
  },
  {
    id: "secret/slack-token",
    severity: "critical",
    category: "secret",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/,
    message: "Possible Slack token detected in added code.",
    suggestion: "Revoke the token in your Slack app settings and use environment configuration.",
    redact: true,
  },
  {
    id: "secret/google-api-key",
    severity: "critical",
    category: "secret",
    pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/,
    message: "Possible Google API key detected in added code.",
    suggestion: "Restrict or rotate the key in Google Cloud Console and move it to env config.",
    redact: true,
  },
  {
    id: "secret/private-key",
    severity: "critical",
    category: "secret",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
    message: "Private key block detected in added code.",
    suggestion: "Never commit private keys; remove it, rotate it, and mount it via a secret manager.",
    redact: true,
  },
  {
    id: "secret/jwt",
    severity: "high",
    category: "secret",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    message: "Hardcoded JWT token detected in added code.",
    suggestion: "Avoid hardcoding JWTs; generate test tokens dynamically or load from env.",
    redact: true,
    skipTests: true,
  },
  {
    id: "secret/hardcoded-assignment",
    severity: "high",
    category: "secret",
    pattern:
      /(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*["'`][^"'`\s${}]{12,}["'`]/i,
    message: "Hardcoded credential assignment detected.",
    suggestion: "Move credentials to environment variables or a secret manager.",
    redact: true,
    skipTests: true,
    skipDocs: true,
  },

  // --- Test weakening / silent skipping (high) ---
  {
    id: "test/js-skip",
    severity: "high",
    category: "test-integrity",
    pattern: /\b(?:it|test|describe)\.(?:skip|todo)\s*\(|\b(?:xit|xtest|xdescribe)\s*\(/,
    message: "Test was skipped or marked todo in added code.",
    suggestion: "Fix the underlying issue instead of disabling the test.",
    skipDocs: true,
  },
  {
    id: "test/python-skip",
    severity: "high",
    category: "test-integrity",
    pattern: /@pytest\.mark\.skip|@unittest\.skip|\bpytest\.skip\s*\(/,
    message: "Python test skip added.",
    suggestion: "Avoid skipping failing tests; fix the root cause or document a real precondition.",
    skipDocs: true,
  },
  {
    id: "test/go-skip",
    severity: "high",
    category: "test-integrity",
    pattern: /\bt\.Skip(?:Now|f)?\s*\(/,
    message: "Go test skip (`t.Skip`) added.",
    suggestion: "Fix the root cause instead of silencing tests with t.Skip.",
    skipDocs: true,
  },
  {
    id: "test/rust-ignore",
    severity: "high",
    category: "test-integrity",
    pattern: /#\[\s*ignore\b/,
    message: "Rust test marked `#[ignore]`.",
    suggestion: "Ensure tests remain enabled or explicitly document why an external dependency is required.",
    skipDocs: true,
  },

  // --- Dangerous / destructive code & commands (critical / high) ---
  {
    id: "danger/rm-rf-root",
    severity: "critical",
    category: "dangerous",
    pattern: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:\/|~|\$HOME|\*)/,
    message: "Destructive `rm -rf` targeting root, home, or wildcard path.",
    suggestion: "Scope deletion strictly to a verified temporary directory or build artifact path.",
    skipDocs: true,
  },
  {
    id: "danger/sql-drop-truncate",
    severity: "high",
    category: "dangerous",
    pattern: /\b(?:DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b/i,
    message: "Destructive SQL DDL statement (`DROP`/`TRUNCATE`) added.",
    suggestion: "Double-check that this destructive statement is intentional and guarded.",
    skipTests: true,
    skipDocs: true,
  },
  {
    id: "danger/eval",
    severity: "high",
    category: "dangerous",
    pattern: /\b(?:eval|new\s+Function)\s*\(/,
    message: "Dynamic code execution (`eval` / `new Function`) detected.",
    suggestion: "Replace dynamic code evaluation with a safe parser or explicit dispatch map.",
    skipTests: true,
    skipDocs: true,
  },
  {
    id: "danger/react-dangerous-html",
    severity: "high",
    category: "dangerous",
    pattern: /\bdangerouslySetInnerHTML\b/,
    message: "`dangerouslySetInnerHTML` added (XSS risk).",
    suggestion: "Render JSX directly or sanitize untrusted HTML with a vetted sanitizer.",
    skipTests: true,
    skipDocs: true,
  },
  {
    id: "danger/chmod-777",
    severity: "high",
    category: "dangerous",
    pattern: /\bchmod\s+(?:-R\s+)?777\b/,
    message: "Overly permissive `chmod 777` detected.",
    suggestion: "Grant least-privilege permissions (e.g. 755 or 644).",
    skipDocs: true,
  },
  {
    id: "danger/force-push",
    severity: "high",
    category: "dangerous",
    pattern: /\bgit\s+push\s+(?:[^\n]*\s)?(?:--force|-f)\b/,
    message: "Force-push command added.",
    suggestion: "Avoid force-pushing in scripts/workflows; prefer `--force-with-lease` if genuinely needed.",
    skipDocs: true,
  },
  {
    id: "danger/shell-exec-interpolation",
    severity: "high",
    category: "dangerous",
    pattern: /\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{/,
    message: "Shell command built with template literal interpolation (injection risk).",
    suggestion: "Use `execFile`/`spawn` with an argument array instead of interpolating into a shell string.",
    skipTests: true,
    skipDocs: true,
  },

  // --- Error handling & leftover debug artifacts (medium / low) ---
  {
    id: "error/empty-catch",
    severity: "medium",
    category: "error-handling",
    pattern: /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/,
    message: "Empty `catch {}` block swallows errors silently.",
    suggestion: "Handle, log, or rethrow the error instead of silently ignoring it.",
    skipTests: true,
    skipDocs: true,
  },
  {
    id: "debug/debugger-statement",
    severity: "medium",
    category: "debug",
    pattern: /^\s*debugger\s*;?\s*$|\b(?:pdb\.set_trace|breakpoint|binding\.pry)\s*\(/,
    message: "Interactive debugger breakpoint left in added code.",
    suggestion: "Remove debugger statements before committing.",
    skipDocs: true,
  },
  {
    id: "debug/console-log",
    severity: "low",
    category: "debug",
    pattern: /\bconsole\.log\s*\(/,
    message: "`console.log(...)` left in production code.",
    suggestion: "Remove temporary debug logging or use the project's structured logger.",
    skipTests: true,
    skipDocs: true,
  },
];
