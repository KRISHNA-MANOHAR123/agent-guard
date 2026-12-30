# DiffGuard (`diffguard-ai`) — Historical Audit Reconciliation

Date: 2026-12-30  
Current repository: `KRISHNA-MANOHAR123/diffguard-ai` (renamed from `agent-guard`)  
Current package: `diffguard-ai@2.0.0` (bin aliases: `diffguard-ai`, `dg`, `agent-guard`)  
Verified install command: `npx github:KRISHNA-MANOHAR123/diffguard-ai scan`

All 22 historical findings (`AG-01`–`AG-22`) from the original `agent-guard` audit are now reconciled in the root [AUDIT.md](internal/AUDIT.md), [SECURITY_REVIEW.md](internal/SECURITY_REVIEW.md), and [CHANGELOG.md](../CHANGELOG.md).

## Key Verified Fixes Since Original Audit
- Multi-secret line redaction & multiline private-key block redaction across Terminal, JSON, Markdown, HTML, and SARIF.
- Secret rules run on both production and test files.
- Untracked files scanned (symlinks skipped); deleted and renamed-away test files caught before `config.ignore`.
- Base-commit config authority in `--base` mode; `scope/config-tamper` covers all policy keys.
- `action.yml` passes all inputs via `env:` with strict allowlist validation, zero `eval`, minimal `contents: read` permissions, and 40-char commit SHAs for `actions/checkout` and `actions/setup-node`.
- Durable append-only JSONL `AuditLog` with SHA-256 chain verification, duplicate ID detection, write-failure rollback, and refusal to append onto broken chains.
- Runnable Claude Code hook (`plugins/claude/hook.mjs`) resolving absolute paths and blocking repo escapes.
- Clean `npm ci` verified with `package.json` & `package-lock.json` synced to `diffguard-ai@2.0.0`.

## Open Items
- `diffguard-ai` is available (HTTP 404) on npm and **not yet published**.
- Gemini CLI, Codex, Cursor, OpenCode, and external MCP clients have not been verified inside live client binaries.
- Concurrent multi-process JSONL appends do not yet use OS-level advisory locking.
- `eval/benchmark.mjs` uses a 28-case synthetic corpus, not real-world PR diffs.
