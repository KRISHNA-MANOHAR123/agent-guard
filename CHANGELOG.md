# Changelog

## 2.0.0 (unreleased — local working tree)

### Security
- Redact all secret matches on a line via `redactAllSecrets()` so multiple keys never leak.
- Scan test files for secrets (removed `skipTests: true` from secret rules).
- Add connection-string (`postgres://`, `mongodb+srv://`, `redis://`, `mysql://`) and `Authorization: Bearer/Basic` secret rules.
- Track and redact multiline private-key blocks (`BEGIN` → `END`).
- Scan untracked files on default working-tree scan (skipping symlinks escaping repo root).
- Raise `scope/protected-path` default severity to `high`.
- Prevent `.agent-guard.json` tampering (`"failOn": "none"`) from silencing itself; load config from base ref when `--base` is passed.
- Harden GitHub Action (`action.yml`) to pass inputs via `env:` instead of shell interpolation and avoid unnecessary rebuilds.
- Harden diff parser for C-style quoted UTF-8 filenames, CRLF/CR line endings, and strict malformed-patch errors.
- Add `validateSafeRelativePath()` and `validateGlobPattern()` path security checks.
- Explicit exit codes (`0` clean, `1` findings, `2` invalid config, `3` scan/git failure, `4` internal error).

### Added
- Expanded test-integrity engine: deleted test files, removed assertions, silenced checkers (`@ts-ignore`, `eslint-disable`, `# type: ignore`, `# noqa`), fake success (`|| true`, `continue-on-error: true`), and lowered strictness/coverage thresholds.
- Inline suppression with required reason (`agent-guard-ignore: <ruleId> reason: <text>`), always reported in output.
- Policy-as-code engine (`src/policy.ts`) with v1 schema validation, profiles, and migration helper.
- Task-specific scope lock (`src/scope.ts`) with expiration and revocation.
- Command authorization evaluator (`src/auth.ts`) returning `ALLOW` / `DENY` / `REQUIRE_APPROVAL`, fail-closed.
- Append-only SHA-256 hash-chained `AuditLog` (`src/audit.ts`) with JSON, Markdown, and HTML export.
- Deterministic risk assessment (`src/risk.ts`) with critical override.
- Multi-format reporting (`src/report.ts`): Markdown, HTML (escaped), SARIF 2.1.0.
- Cross-platform CI matrix (Ubuntu, Windows, macOS on Node 20 & 22).
- Synthetic benchmark corpus (`eval/benchmark.mjs`).
- Fixed 3D website (`docs/index.html`) black screen by adding `<script type="importmap">` for Three.js addons and added interactive bouncy letter physics.

## 0.1.0
- Initial CLI, GitHub Action, rules engine, and GitHub Pages site.
