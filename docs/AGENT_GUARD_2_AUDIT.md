# Agent Guard 2.0 — Repository Security & Architecture Audit

Date: 2026-12-30  
Repository: `KRISHNA-MANOHAR123/agent-guard`  
Baseline version: `0.1.0`  
Runtime dependencies in core: `0` (devDependencies: `@types/node`, `typescript`)

## Scope of Inspection

Files inspected directly during this audit:

- `package.json`, `tsconfig.json`
- `src/types.ts`, `src/config.ts`, `src/glob.ts`, `src/diff.ts`, `src/rules.ts`, `src/scanner.ts`, `src/format.ts`, `src/cli.ts`, `src/index.ts`, `src/agent-guard.test.ts`
- `action.yml`, `.github/workflows/ci.yml`
- Previously updated uncommitted local fixes in `src/rules.ts`, `src/scanner.ts`, `src/config.ts`, `src/cli.ts`, `src/index.ts`, `src/agent-guard.test.ts`

## Findings Summary

| ID | Severity | Category | Affected File | Status |
|---|---|---|---|---|
| AG-01 | Critical | Secret leakage in snippets | `src/rules.ts`, `src/scanner.ts` | Fixed locally (needs multiline private-key extension) |
| AG-02 | Critical | Test files excluded from secret rules | `src/rules.ts` | Open — Stage 2 |
| AG-03 | Critical | Multiline private-key bodies not redacted | `src/rules.ts`, `src/scanner.ts` | Open — Stage 2 |
| AG-04 | Critical | Connection strings & auth headers undetected | `src/rules.ts` | Open — Stage 2 |
| AG-05 | High | `scope/protected-path` defaults to `medium` | `src/scanner.ts` | Open — Stage 2 |
| AG-06 | High | Untracked files skipped on default scan | `src/cli.ts` | Fixed locally |
| AG-07 | High | Deleted test files skipped | `src/scanner.ts` | Fixed locally |
| AG-08 | High | Config tampering (`failOn: "none"`) bypass | `src/scanner.ts`, `src/config.ts`, `src/cli.ts` | Partially fixed locally; needs base-branch comparison in CI |
| AG-09 | High | Shell interpolation in GitHub Action | `action.yml` | Open — Stage 7 |
| AG-10 | High | Unpinned third-party GitHub Actions | `action.yml`, `.github/workflows/ci.yml` | Open — Stage 7 |
| AG-11 | High | Diff parser ignores quoted/Unicode filenames & malformed patches | `src/diff.ts` | Open — Stage 2 |
| AG-12 | High | Path traversal / Windows drive / malformed glob handling | `src/glob.ts` | Open — Stage 2 |
| AG-13 | High | Scanner/git failures exit code ambiguity | `src/cli.ts` | Open — Stage 2 |
| AG-14 | Medium | Weakened assertions, silenced checkers, fake CI success missed | `src/rules.ts`, `src/scanner.ts` | Open — Stage 3 |
| AG-15 | Medium | No inline suppression with required reason & audit | `src/scanner.ts` | Open — Stage 2 |
| AG-16 | Medium | No structured policy-as-code schema validation | `src/config.ts` | Open — Stage 4 |
| AG-17 | Medium | No task-specific scope / authorization boundary API | (new modules) | Open — Stage 5 |
| AG-18 | Medium | No append-only audit event log with integrity verification | (new module) | Open — Stage 5 |
| AG-19 | Medium | No Markdown, HTML, or SARIF report formats | `src/format.ts` | Open — Stage 6 |
| AG-20 | Medium | Bare `npx agent-guard` collides with unrelated npm package | `README.md`, docs, plugins | Fixed locally (`npx github:KRISHNA-MANOHAR123/agent-guard`); npm rename decision pending |
| AG-21 | Low | CI tests only Ubuntu; no Windows/macOS matrix | `.github/workflows/ci.yml` | Open — Stage 7 |
| AG-22 | Low | No reproducible synthetic benchmark corpus | (new `eval/` directory) | Open — Stage 8 |

## Detailed Findings

### AG-01 — Secret leakage when multiple secrets share a line
- **Severity:** Critical
- **Affected file:** `src/rules.ts`, `src/scanner.ts`
- **Existing behavior (original):** `redactSecret(line, match)` only replaced the first match of the single triggering rule, so a second secret on the same line leaked verbatim into another rule's snippet.
- **Why it is a problem:** Both terminal output and JSON reports could expose live credentials.
- **Recommended correction:** Apply `redactAllSecrets(line)` across all secret rules before constructing any snippet.
- **Verification method:** Regression test with two distinct API keys on one line confirming neither appears in human or JSON output. *(Fixed locally and passing.)*

### AG-02 — Test files excluded from secret detection
- **Severity:** Critical
- **Affected file:** `src/rules.ts` (`secret/jwt`, `secret/hardcoded-assignment`, `secret/unquoted-env-assignment`)
- **Existing behavior:** `skipTests: true` skips those rules on any path matching `TEST_FILE_RE`.
- **Why it is a problem:** AI agents frequently paste real staging/production credentials into test fixtures and snapshots.
- **Recommended correction:** Remove `skipTests: true` from secret rules so test files are scanned for secrets like production code. Document expected false-positive handling via explicit inline suppression with reason.
- **Verification method:** Unit test placing JWT, quoted password, and unquoted `DB_PASSWORD=` inside `src/auth.test.ts` and asserting findings are reported and redacted.

### AG-03 — Multiline private-key bodies not detected or redacted as a region
- **Severity:** Critical
- **Affected file:** `src/rules.ts`, `src/scanner.ts`
- **Existing behavior:** Only the `-----BEGIN ... PRIVATE KEY-----` header line is flagged; subsequent base64 body lines inside the diff remain unredacted if flagged by another rule or context.
- **Why it is a problem:** Private keys span multiple lines; full-region tracking prevents body leakage in reports.
- **Recommended correction:** Track private-key block state per file (`BEGIN` → `END`), mark body lines as redacted, and ensure no base64 key line leaks through any snippet.
- **Verification method:** Regression test with synthetic multiline PEM block asserting full redaction of header and body lines.

### AG-04 — Missing connection-string and Authorization-header rules
- **Severity:** Critical
- **Affected file:** `src/rules.ts`
- **Existing behavior:** No dedicated rules for `postgres://user:pass@host`, `mongodb+srv://user:pass@host`, `redis://:pass@host`, `mysql://user:pass@host`, or `Authorization: Bearer <token>`.
- **Why it is a problem:** Common credential leaks bypass detection.
- **Recommended correction:** Add redacted rules for credentialed URIs and hardcoded `Authorization: Bearer/Basic` headers.
- **Verification method:** Regression tests verifying detection and redaction (no raw password or token in output).

### AG-05 — Protected path edits default to `medium` severity
- **Severity:** High
- **Affected file:** `src/scanner.ts`
- **Existing behavior:** `scope/protected-path` emits severity `medium`, while `DEFAULT_CONFIG.failOn` is `"high"`. Modifying `.github/workflows/ci.yml` or `.env` passes by default!
- **Why it is a problem:** Agents can weaken CI or alter secrets config without failing the default check.
- **Recommended correction:** Raise `scope/protected-path` default severity to `high` (and honor policy-as-code `enforcement.protectedPaths` when configured).
- **Verification method:** Unit test modifying `.github/workflows/ci.yml` with `DEFAULT_CONFIG` asserting `passed === false`.

### AG-08 — Config tampering in CI requires base-branch comparison
- **Severity:** High
- **Affected file:** `src/scanner.ts`, `src/cli.ts`
- **Existing behavior:** Local fix flags `"failOn": "none"` and non-empty `"disabledRules"` in `.agent-guard.json` diffs, and prevents `shouldFail()` from honoring `failOn: "none"` when `scope/config-tamper` is present. However, if a PR renames or alters other fields in `.agent-guard.json` (like `maxLines`, `protectedPaths`, or `ignore`), the CLI still loads the PR's version instead of the base branch's version.
- **Why it is a problem:** An agent can weaken policy before the scanner runs against its own diff.
- **Recommended correction:** When `--base <ref>` is specified, attempt to read `.agent-guard.json` from `<base>:.agent-guard.json` (when not explicitly overridden with `--config`) and flag any modification to `.agent-guard.json`, `.github/workflows/**`, or `.git/hooks/**` as `high`.
- **Verification method:** CLI integration test in a temp git repo with `--base` where HEAD weakens `.agent-guard.json`.

### AG-09 & AG-10 — GitHub Action shell interpolation and unpinned actions
- **Severity:** High
- **Affected file:** `action.yml`, `.github/workflows/ci.yml`
- **Existing behavior:** `action.yml` interpolates `${{ inputs.* }}` directly inside `bash` `run:` blocks and rebuilds TypeScript with `npm ci && npm run build` on every run. Third-party actions use mutable tags (`@v4`).
- **Why it is a problem:** Direct interpolation of untrusted inputs risks shell injection; mutable tags increase supply-chain risk.
- **Recommended correction:** Pass all action inputs via `env:` variables, validate input values strictly, avoid rebuilding when `dist/cli.js` exists, support SARIF upload, and pin action references (with exact note if SHAs require network verification).
- **Verification method:** Action YAML inspection and local CLI invocation tests matching action flags.

### AG-11 — Diff parser edge cases (quoted/Unicode filenames, CRLF, malformed patches)
- **Severity:** High
- **Affected file:** `src/diff.ts`
- **Existing behavior:** `parseUnifiedDiff` uses a naive regex for `diff --git a/... b/...`, does not unescape Git C-style quoted/octal UTF-8 filenames (`"..."`), ignores standalone `\r` line endings, and silently returns `[]` on malformed non-empty diff input.
- **Why it is a problem:** Non-ASCII filenames appear garbled and malformed patches silently produce a clean `PASS`.
- **Recommended correction:** Add `unquoteGitPath()` supporting octal UTF-8 sequences and standard escapes, normalize CRLF/CR newlines, and expose `parseUnifiedDiffStrict()` returning structured errors when non-empty input has no valid diff headers.
- **Verification method:** Unit tests for quoted paths, UTF-8 octal filenames (e.g. `café.ts`), renamed files, binary files, CRLF diffs, and malformed non-empty patches.

### AG-12 — Path security & malformed glob handling
- **Severity:** High
- **Affected file:** `src/glob.ts`
- **Existing behavior:** `normalizePath` only converts backslashes and strips leading `./`; it does not detect directory traversal (`..`), absolute paths, Windows drive letters (`C:\...`), or null bytes.
- **Why it is a problem:** Crafted paths in diffs or policies could bypass `protectedPaths` or `allow` checks.
- **Recommended correction:** Add `validateSafeRelativePath()`, `normalizeSafePath()`, and `validateGlobPattern()` rejecting null bytes, traversal segments (`..`), Windows drive paths, and malformed patterns. Document symlink behavior clearly.
- **Verification method:** Unit tests for `../secret`, `/etc/passwd`, `C:\Windows\System32`, `a\0b`, and valid nested relative paths.

### AG-13 — Exit code ambiguity on scanner/git errors
- **Severity:** High
- **Affected file:** `src/cli.ts`
- **Existing behavior:** All errors exit with code `2`. There is no distinction between invalid config/arguments, git/scanner execution failure, and internal errors.
- **Why it is a problem:** CI workflows cannot distinguish misconfiguration from broken git state or shallow clone errors.
- **Recommended correction:** Define explicit documented exit codes:
  - `0` — Clean scan (or no findings at/above threshold)
  - `1` — Security/policy findings at/above threshold
  - `2` — Invalid CLI arguments or configuration
  - `3` — Scanner or git execution failure (e.g., missing base commit, malformed patch)
  - `4` — Unexpected internal error
- **Verification method:** CLI tests verifying exit codes for each category.

### AG-14 — Missing test-integrity & checker-silencing rules
- **Severity:** Medium
- **Affected file:** `src/rules.ts`, `src/scanner.ts`
- **Existing behavior:** Only skips (`test.skip`, `t.Skip`, `@pytest.mark.skip`, `#[ignore]`), `.only`, and deleted test files are caught. Removed assertions, `@ts-ignore`, `eslint-disable`, `# type: ignore`, `# noqa`, `|| true`, and `continue-on-error: true` pass silently.
- **Why it is a problem:** Agents can make failing CI pass by weakening assertions or silencing typecheckers/linters.
- **Recommended correction:** Expand test-integrity rules and detect removed assertion lines in test files, silenced checkers, fake CI success, and lowered coverage/strictness thresholds.
- **Verification method:** Dedicated test-integrity unit & regression test suite covering all ecosystems.

### AG-15 — No inline suppression with audit trail
- **Severity:** Medium
- **Affected file:** `src/scanner.ts`
- **Existing behavior:** No way to allow a single justified finding without disabling the entire rule globally.
- **Why it is a problem:** False positives encourage teams to disable whole rules.
- **Recommended correction:** Support `agent-guard-ignore: <ruleId> reason: <explanation>` on the same line (never allowing suppression of `scope/config-tamper`), require a non-empty reason, and always include suppressed findings in the report (`suppressions[]`).
- **Verification method:** Unit test confirming suppression requires a reason, surfaces in `result.suppressions`, and cannot suppress `scope/config-tamper`.

### AG-16 to AG-22 — Architecture & Product Extensions
See Stages 4–9 implementation plans:
- **Stage 4:** Policy-as-code engine (`src/policy.ts`) with strict v1 schema validation, profiles, custom safe rules, deterministic precedence, and migration helper.
- **Stage 5:** Task scope lock (`src/scope.ts`), command authorization API (`src/auth.ts`), and append-only SHA-256 hash-chained audit engine (`src/audit.ts`).
- **Stage 6:** Explainable deterministic risk assessment (`src/risk.ts`) and multi-format reporting (`src/report.ts`: Terminal, JSON, Markdown, HTML-escaped, SARIF 2.1.0).
- **Stage 7:** Hardened `action.yml` and cross-platform CI matrix (Ubuntu, Windows, macOS; Node 20 & 22).
- **Stage 8:** Synthetic benchmark corpus (`eval/`), real precision/recall/latency measurements, updated docs (`ARCHITECTURE.md`, `SECURITY_MODEL.md`, `POLICY_ENGINE.md`, `AGENT_INTEGRATIONS.md`, `BENCHMARKS.md`, `FAQ.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `ROADMAP.md`), and aligned `README.md` / `docs/index.html`.

## Explicit Limitations (Cannot Be Solved by Diff Scanning Alone)

1. Post-change diff scanning **cannot prevent** an agent from executing a shell command or reading a secret file before the diff is created. Execution-time protection requires hooking into an agent's tool-dispatch boundary (e.g., via the command authorization API / MCP boundary).
2. Local audit logs stored on the same machine cannot protect themselves against an attacker with write access to that host.
3. Regex-based detection has inherent precision/recall trade-offs compared to full language AST parsers (which would break the zero-runtime-dependency core).
