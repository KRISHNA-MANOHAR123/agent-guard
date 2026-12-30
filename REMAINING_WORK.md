# Remaining Work & Known Limitations

Updated: 2026-12-30 (branch: `fix/audit-hardening`, uncommitted local changes)

## Requires User Decision
- **npm package name collision:** `package.json` is currently named `agent-guard-cli` (`version: 2.0.0`). Bare `npx agent-guard` runs an unrelated npm package (`dipampaul17/AgentGuard`). Free npm candidates verified earlier: `diffguard-ai`, `patchguard-cli`, `agent-diffguard`.
- **Publishing / pushing:** No commits or pushes made on `fix/audit-hardening` pending explicit approval.

## Untested External Runtimes
- **Gemini CLI, OpenAI Codex, Cursor, OpenCode:** Repository contains instruction/manifest files (`GEMINI.md`, `AGENTS.md`, `gemini-extension.json`, `.well-known/ai-plugin.json`), **not** live verified pre-execution hooks. Do not advertise them as execution-time enforcement.
- **MCP server (`agent-guard mcp`):** Verified via direct JSON-RPC handler unit tests (`src/agent-guard-v4.test.ts`), not yet verified inside an external MCP desktop/CLI client.
- **Claude Code hook (`plugins/claude/hook.mjs`):** Verified via local stdin/stdout/exit-code integration tests (`exit 0` allow, `exit 2` block/fail-closed); not yet verified inside a live Claude Code session.

## Future Engineering Enhancements
- **Composite GitHub Action live test:** Add a dedicated workflow job invoking `uses: ./` with valid and invalid inputs on Ubuntu, Windows, and macOS.
- **Real-world PR benchmark corpus:** Expand `eval/benchmark.mjs` beyond the 28 synthetic cases with anonymized real agent PR diffs.
- **Pre-execution test suite integration:** Extend `agent-guard verify` beyond `node --test` to support `pytest`, `go test`, and `vitest`/`jest` JSON reporters.
- **Pre-built Action distribution:** Optionally bundle `dist/cli.js` on release tags so composite Action runs skip even the fallback build check.
