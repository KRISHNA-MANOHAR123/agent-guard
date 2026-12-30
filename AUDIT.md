# DiffGuard (`diffguard-ai`) — Repository Audit

Date: 2026-12-30  
Repository: `KRISHNA-MANOHAR123/diffguard-ai` (renamed from `agent-guard`)  
Package: `diffguard-ai@2.0.0` (bin aliases: `diffguard-ai`, `dg`, `agent-guard`)  
Runtime dependencies: `0`

## Fixed & Tested Findings
- **Secret detection & redaction:** `redactAllSecrets()`, multiline private-key blocks, test-file secret scanning, connection strings, `Authorization` headers, unquoted env assignments, and cross-format redaction (Terminal, JSON, Markdown, HTML, SARIF).
- **Tamper resistance:** Base-commit config authority in `--base` mode; `scope/config-tamper` covers `failOn`, `disabledRules`, `ignore`, `protectedPaths`, `allow`, `maxFiles`, `maxLines`; inline waivers blocked on `critical` findings and recorded in SARIF.
- **Test integrity:** `deleted-file`, `renamed-away` (checked before `config.ignore`), skips, `.only`, removed assertions, silenced checkers, fake CI success, relaxed TS/coverage configs, and `ci-step-removed`.
- **GitHub Actions & CI:** `action.yml` passes inputs via `env:` with strict allowlist validation and zero `eval`; `.github/workflows/ci.yml` uses `contents: read`, 3-OS matrix (Ubuntu, Windows, macOS; Node 20 & 22), and immutable 40-char commit SHAs (`actions/checkout@11d5960a...`, `actions/setup-node@49933ea5...`).
- **Authorization & hooks:** Strict runtime validation in `authorizeOperation()`, conservative `parseShellCommand()`, runnable Claude Code hook (`plugins/claude/hook.mjs`) resolving absolute paths and blocking repo escapes, and zero-dep stdio MCP server (`src/mcp.ts`).
- **Durable audit logging:** Append-only JSONL (`mode: 0o600`), load-time SHA-256 chain verification, duplicate ID detection, rollback on write failure, and refusal to append onto a broken chain.
- **Package & lockfile:** Both `package.json` and `package-lock.json` are `diffguard-ai@2.0.0`; clean `npm ci` verified.

## Open Findings
- **npm publication:** `diffguard-ai` is **not yet published** on the npm registry (install via `npx github:KRISHNA-MANOHAR123/diffguard-ai`).
- **Live external runtimes:** Gemini CLI, Codex, Cursor, OpenCode, and external MCP client binaries have not been tested inside those live apps.
- **Corpus scope:** `eval/benchmark.mjs` uses a 28-case synthetic corpus, not real-world PR diffs.

## Accepted Risks & Limits
- Post-change diff scanning cannot stop shell commands before they execute.
- `parseShellCommand()` is conservative token analysis, not an OS sandbox or container.
- Local JSONL audit logs are tamper-evident, not tamper-proof against host root/write access.
