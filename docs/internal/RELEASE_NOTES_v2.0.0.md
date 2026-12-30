# DiffGuard `v2.0.0` Release Notes

**Repository:** `https://github.com/KRISHNA-MANOHAR123/diffguard-ai`  
**Package:** `diffguard-ai@2.0.0` *(not yet published to npm — currently installable via GitHub)*  
**CLI aliases:** `diffguard-ai`, `dg`, `agent-guard`  
**Runtime dependencies:** `0`

## Install / Run
```sh
npx github:KRISHNA-MANOHAR123/diffguard-ai scan
```

## Highlights
- Renamed repository and npm package to **`diffguard-ai`** (short command **`dg`**) to avoid collision with the unrelated npm `agent-guard` package.
- **Secret detection & redaction:** Full-line redaction (`redactAllSecrets()`), multiline private-key block tracking, test-file scanning, connection strings, `Authorization` headers, and cross-format redaction (Terminal, JSON, Markdown, HTML, SARIF 2.1.0).
- **Test-integrity engine:** Detects deleted tests, renamed-away tests (before `config.ignore`), `.skip`, `.only`, removed assertions, silenced checkers, fake CI success, lowered TS/coverage thresholds, and removed CI test commands.
- **Tamper resistance:** `--base` loads config strictly from the base commit; `scope/config-tamper` covers all policy keys and cannot be silenced by `failOn: "none"` or inline waivers.
- **Pre-execution & MCP:** Strict fail-closed `authorizeOperation()`, conservative `parseShellCommand()`, runnable Claude Code hook (`plugins/claude/hook.mjs`), and zero-dep stdio MCP server (`src/mcp.ts`).
- **Durable audit log:** Append-only JSONL (`0o600`), SHA-256 chain verification, duplicate ID detection, write-failure rollback, and refusal to append onto broken chains.
- **Hardened GitHub Actions & CI:** `env:`-only inputs, strict allowlist validation, zero `eval`, `permissions: { contents: read }`, immutable 40-char SHAs, and 3-OS matrix (Ubuntu, Windows, macOS; Node 20 & 22).

## Verification Evidence
- `npm ci --no-audit --no-fund` — exit `0`
- `npm run typecheck` — exit `0`
- `npm test` — `61/61` passed (`0` failed, `0` skipped, `20` suites)
- `npm run build` — exit `0`
- `npm run self-check` — exit `0`
- `npm run bench` — `28` synthetic cases (`20 TP, 0 FP, 8 TN, 0 FN`, `27.23 ms`, `6.94 MB` heap)

## Known Limitations
- Post-change diff scanning cannot intercept commands before execution.
- `parseShellCommand()` is not an OS-level sandbox.
- Local JSONL audit logs are tamper-evident, not tamper-proof against host write access.
- Gemini CLI, Codex, Cursor, OpenCode, and external MCP clients are untested inside live client binaries.
- Concurrent multi-process JSONL appends lack OS-level advisory file locking.
