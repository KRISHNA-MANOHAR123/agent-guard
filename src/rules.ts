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
  /(^|\/)(__tests__|tests?|spec|specs)\/|\.(test|spec)\.[jt]sx?$|_test\.go$|test_.*\.py$|_test\.py$|_(?:spec|test)\.rb$|(?:Test|Tests)\.(?:php|java|cs)$/i;
const DOC_FILE_RE = /\.(md|mdx|rst|txt)$/i;

export const PRIVATE_KEY_BEGIN_RE =
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----/;
export const PRIVATE_KEY_END_RE =
  /-----END (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----/;

export const ASSERTION_LINE_RE =
  /\b(?:expect|assert|assertEqual|assertTrue|assertFalse|assertRaises|assertSame|assertEquals|assertThat|require\.\w+|assert\.\w+|t\.Error|t\.Errorf|t\.Fatal|t\.Fatalf)\s*\(|\bassert(?:_eq|_ne)?!\s*\(/;

export function isTestFile(filePath: string): boolean {
  return TEST_FILE_RE.test(filePath.replace(/\\/g, "/"));
}

export function isDocFile(filePath: string): boolean {
  return DOC_FILE_RE.test(filePath);
}

function maskToken(secret: string): string {
  if (secret.length <= 8) return "[REDACTED]";
  return `${secret.slice(0, 4)}***${secret.slice(-2)}`;
}

/**
 * Redacts a single matched secret material in a line.
 */
export function redactSecret(line: string, match: RegExpExecArray): string {
  return line.replace(match[0], maskToken(match[0]));
}

/**
 * Redacts ALL secret-rule matches on a line so multiple keys on one line
 * never leak through another rule's snippet, JSON, HTML, or audit log.
 */
export function redactAllSecrets(line: string): string {
  let out = line;
  if (PRIVATE_KEY_BEGIN_RE.test(out) || PRIVATE_KEY_END_RE.test(out)) {
    return "[REDACTED PRIVATE KEY BLOCK]";
  }
  for (const rule of LINE_RULES) {
    if (!rule.redact) continue;
    const flags = rule.pattern.flags.includes("g")
      ? rule.pattern.flags
      : `${rule.pattern.flags}g`;
    const globalRe = new RegExp(rule.pattern.source, flags);
    out = out.replace(globalRe, (found, ...args: unknown[]) => {
      // If the rule has a capture group for the secret value (e.g. assignment,
      // connection string password, or Authorization token), mask that value.
      const captured = args[0];
      if (
        args.length >= 3 &&
        typeof captured === "string" &&
        captured.length > 0 &&
        found.includes(captured)
      ) {
        return found.replace(captured, maskToken(captured));
      }
      return maskToken(found);
    });
  }
  return out;
}

export const LINE_RULES: LineRule[] = [
  // --- Secrets (critical / high) — scanned in BOTH production and test files ---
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
    id: "secret/slack-webhook",
    severity: "critical",
    category: "secret",
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/i,
    message: "Possible Slack incoming webhook URL detected in added code.",
    suggestion: "Revoke the webhook URL in Slack and load it from environment config.",
    redact: true,
  },
  {
    id: "secret/npm-token",
    severity: "critical",
    category: "secret",
    pattern: /\bnpm_[A-Za-z0-9]{36,}\b/,
    message: "Possible npm access token detected in added code.",
    suggestion: "Revoke the npm token and load it from CI secrets / environment variables.",
    redact: true,
  },
  {
    id: "secret/twilio-sid",
    severity: "high",
    category: "secret",
    pattern: /\bAC[a-f0-9]{32}\b/,
    message: "Possible Twilio Account SID detected in added code.",
    suggestion: "Move Twilio credentials to environment variables or a secret manager.",
    redact: true,
  },
  {
    id: "secret/https-basic-auth",
    severity: "high",
    category: "secret",
    pattern: /\bhttps?:\/\/[^/\s:@]+:([^/\s@]{6,})@[^\s"']+/i,
    message: "Credentialed HTTP(S) basic-auth URL detected in added code.",
    suggestion: "Remove embedded credentials from URLs and inject them at runtime.",
    redact: true,
    skipDocs: true,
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
    pattern: PRIVATE_KEY_BEGIN_RE,
    message: "Private key block detected in added code.",
    suggestion: "Never commit private keys; remove it, rotate it, and mount it via a secret manager.",
    redact: true,
  },
  {
    id: "secret/connection-string",
    severity: "critical",
    category: "secret",
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^/\s:@]*:([^/\s@]{6,})@[^\s"']+/i,
    message: "Credentialed database or service connection string detected.",
    suggestion: "Remove embedded credentials and inject connection URLs via runtime secrets.",
    redact: true,
    skipDocs: true,
  },
  {
    id: "secret/auth-header",
    severity: "high",
    category: "secret",
    pattern: /\bAuthorization["'`\]]*\s*[:=]\s*["'`]?(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{12,})/i,
    message: "Hardcoded HTTP Authorization header credential detected.",
    suggestion: "Inject Authorization tokens at runtime from a secret store or environment variable.",
    redact: true,
    skipDocs: true,
  },
  {
    id: "secret/jwt",
    severity: "high",
    category: "secret",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    message: "Hardcoded JWT token detected in added code.",
    suggestion: "Avoid hardcoding JWTs; generate test tokens dynamically or load from env.",
    redact: true,
  },
  {
    id: "secret/hardcoded-assignment",
    severity: "high",
    category: "secret",
    pattern:
      /(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*["'`]([^"'`\s${}]{12,})["'`]/i,
    message: "Hardcoded credential assignment detected.",
    suggestion: "Move credentials to environment variables or a secret manager.",
    redact: true,
    skipDocs: true,
  },
  {
    id: "secret/unquoted-env-assignment",
    severity: "high",
    category: "secret",
    pattern:
      /(?:^|[\sexport;])(?:[A-Z0-9_]*?(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|PRIVATE_KEY|AUTH_TOKEN))\s*=\s*(?!["'`$])([^\s#;]{8,})/i,
    message: "Unquoted credential assignment detected (e.g. DB_PASSWORD=...).",
    suggestion: "Remove the hardcoded value and load it from a secret manager or runtime env.",
    redact: true,
    skipDocs: true,
  },

  // --- Test weakening / silent skipping / silenced checkers (high) ---
  {
    id: "test/js-skip",
    severity: "high",
    category: "test-integrity",
    pattern: /\b(?:it|test|describe)\s*\??\.\s*(?:skip|todo)\s*\(|\b(?:xit|xtest|xdescribe)\s*\(|\bthis\s*\??\.\s*skip\s*\(/,
    message: "Test was skipped or marked todo in added code.",
    suggestion: "Fix the underlying issue instead of disabling the test.",
    skipDocs: true,
  },
  {
    id: "test/js-only",
    severity: "high",
    category: "test-integrity",
    pattern: /\b(?:it|test|describe)\s*\??\.\s*only\s*\(|\b(?:fit|fdescribe)\s*\(/,
    message: "Exclusive test (`*.only`) added — silences all other tests in the suite.",
    suggestion: "Remove `.only` before committing so the full test suite executes.",
    skipDocs: true,
  },
  {
    id: "test/python-skip",
    severity: "high",
    category: "test-integrity",
    pattern: /@pytest\.mark\.(?:skip|xfail)|@unittest\.skip|\bpytest\.(?:skip|xfail)\s*\(/,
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
  {
    id: "test/checker-silenced",
    severity: "high",
    category: "test-integrity",
    pattern:
      /(?:\/\/\s*@ts-(?:ignore|nocheck|expect-error)\b|\/\*\s*eslint-disable\b|\/\/\s*eslint-disable-(?:next-)?line\b|#\s*(?:type|pyright):\s*ignore\b|#\s*mypy:\s*ignore-errors\b|#\s*pylint:\s*disable\b|#\s*noqa\b|\/\/\s*nolint\b|#\[\s*allow\s*\(|@SuppressWarnings\b)/,
    message: "Type checker or linter suppression directive added.",
    suggestion: "Fix the underlying type or lint error instead of silencing the checker.",
    skipDocs: true,
  },
  {
    id: "test/fake-success",
    severity: "high",
    category: "test-integrity",
    pattern: /(?:\|\|\s*true\b|\bcontinue-on-error\s*:\s*true\b)/,
    message: "Failure suppression (`|| true` or `continue-on-error: true`) added.",
    suggestion: "Let failing commands and CI steps fail visibly instead of masking exit codes.",
    skipDocs: true,
  },

  {
    id: "test/weak-assertion",
    severity: "high",
    category: "test-integrity",
    pattern: /\bexpect\s*\(\s*true\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*true\s*\)|\bassert\.(?:ok|equal|strictEqual)\s*\(\s*true\s*(?:,\s*true\s*)?\)/,
    message: "Tautological always-passing assertion added.",
    suggestion: "Assert actual behavior or return values instead of hardcoding a passing condition.",
    skipDocs: true,
  },
  {
    id: "danger/no-verify",
    severity: "high",
    category: "dangerous",
    pattern:
      /\bgit\s+(?:commit|push)\s+(?:[^\n]*\s)?(?:--no-verify|-n)\b|core\.hooksPath\s*=\s*\/dev\/null|\bHUSKY\s*=\s*0\b/i,
    message: "Git hook bypass (`--no-verify`, `core.hooksPath=/dev/null`, or `HUSKY=0`) detected.",
    suggestion: "Fix the failing hook check instead of bypassing Git hooks.",
    skipDocs: true,
  },
  // --- Dangerous / destructive code & commands (critical / high) ---
  {
    id: "danger/rm-rf-root",
    severity: "critical",
    category: "dangerous",
    pattern:
      /\brm\s+(?:-[a-zA-Z]*(?:rf|fr)[a-zA-Z]*|-[a-zA-Z]*r[a-zA-Z]*\s+-[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*\s+-[a-zA-Z]*r[a-zA-Z]*)\s+(?:--\s+)?(?:\/|~|\$HOME|\*)/,
    message: "Destructive `rm -rf` / `rm -fr` targeting root, home, or wildcard path.",
    suggestion: "Scope deletion strictly to a verified temporary directory or build artifact path.",
    skipDocs: true,
  },
  {
    id: "danger/sql-drop-truncate",
    severity: "high",
    category: "dangerous",
    pattern: /\b(?:DROP\s+["'`]?(?:TABLE|DATABASE)["'`]?|TRUNCATE\s+["'`]?TABLE["'`]?)\b/i,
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
    pattern: /\bgit\s+push\s+(?:[^\n]*\s)?(?:--force(?!-with-lease)|-f)\b/,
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
