# Security Review — DiffGuard (`diffguard-ai`)

Date: 2026-12-30  
Repository: `KRISHNA-MANOHAR123/diffguard-ai`  
Package: `diffguard-ai@2.0.0`

## Verified & Tested Mitigations
- **Redaction before serialization:** `redactAllSecrets()` runs on every finding snippet, report format, and audit event; multiline PEM blocks emit `[REDACTED PRIVATE KEY BLOCK]`.
- **Base-branch config authority:** `--base` loads `.agent-guard.json` strictly from `<base>:.agent-guard.json`, falling back to `DEFAULT_CONFIG` (never PR working tree).
- **Immutable GitHub Actions:** Both `actions/checkout` (`11d5960a326750d5838078e36cf38b85af677262`) and `actions/setup-node` (`49933ea5288caeca8642d1e84afbd3f7d6820020`) are pinned to 40-char commit SHAs; CI workflow uses minimal `permissions: { contents: read }`.
- **Safe action inputs:** `action.yml` passes all inputs through `env:` with strict allowlist validation, double-quoted expansions, and zero `eval`.
- **Fail-closed authorization:** `authorizeOperation()` validates `tool`, `taskId`, `operation`, `humanApproved`, `command`, `targetPath`, and `expiresAt`, rejecting unclosed quotes and malformed inputs without executing commands.
- **Durable hash-chained audit logs:** `AuditLog` uses append-only JSONL (`0o600`), verifies SHA-256 chain integrity and duplicate IDs on load, does not mutate memory on failed writes, and refuses to append onto a broken chain.
- **Path & symlink protection:** `validateSafeRelativePath()` blocks `..`, absolute paths, drive letters, UNC paths, and null bytes; untracked file scans skip symlinks via `lstatSync`; Claude Code hook resolves absolute paths and blocks repo escapes.

## Open Findings
- `diffguard-ai` is not yet published to the npm registry.
- Gemini CLI, Codex, Cursor, OpenCode, and external MCP clients are untested inside their live host apps.
- Concurrent multi-process JSONL appends do not yet use OS-level advisory file locking.

## Accepted Risks
- Static diff scanning is post-execution detection, not pre-execution enforcement.
- Shell command parsing is not an OS-level sandbox.
- Local JSONL logs cannot resist an attacker with write access to the host filesystem.
