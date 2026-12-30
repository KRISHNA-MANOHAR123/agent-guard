# Agent Guard — Progress Log

Date: 2026-12-30  
Runtime dependencies: `0`  
Latest local validation: `45/45` tests passed (`0` fail, `0` skipped), benchmark `29.16 ms` / `6.93 MB` heap.

## Completed (Local — Uncommitted, Not Pushed)
- Phase Zero docs: `AUDIT.md`, `ARCHITECTURE.md`, `SECURITY_REVIEW.md`, `IMPLEMENTATION_PLAN.md`.
- Command authorization hardened (`src/auth.ts`): `parseShellCommand()` detects `&&`, `||`, `;`, `|`, `` ` ``, `$(...)`; denies `rm -rf /` and `curl|wget | sh`; requires human approval for chaining and privileged commands; zero shell execution; fail-closed.
- Test verification engine (`src/verify.ts` + `agent-guard verify`): parses `node --test` summary counters and fails on non-zero exit, count drop below `--min-tests`, or skipped tests above `--max-skipped`.
- Zero-dependency stdio MCP server (`src/mcp.ts` + `agent-guard mcp`): `initialize`, `tools/list`, `tools/call` (`scan_diff`, `check_policy`, `authorize_command`, `inspect_scope`, `get_security_status`) with input validation and secret redaction.
- Runnable Claude Code hook adapter (`plugins/claude/hook.mjs`): exits `0` (allow) or `2` (block) on `Bash` and protected-path edits; fail-closed on invalid JSON.
- `agent-guard status` CLI command reporting version, dependency footprint, local config/hook presence, and exit codes.
- Community templates: `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/feature_request.yml`, `.github/PULL_REQUEST_TEMPLATE.md`.
- New test suite: `src/agent-guard-v4.test.ts` (7 new tests; total **45/45 passing**).
- Uncommitted website update: `docs/index.html` liquid-silk obsidian GLSL sculpture shader (visually verified on `http://localhost:8765/`).

## Remaining / Blocked (Requires Authorization or External Steps)
- Commit/push current local changes to `origin/main` (awaiting explicit approval).
- Pin third-party GitHub Actions (`actions/checkout@v4`, `actions/setup-node@v4`) to full commit SHAs.
- Rename/publish npm package to resolve collision with bare `npx agent-guard` (free candidates verified earlier: `diffguard-ai`, `patchguard-cli`, `agent-diffguard`).
- Expand `eval/` corpus with anonymized real-world agent PR diffs.
- Wire runtime hooks for Gemini CLI, Codex, Cursor, and OpenCode once verified against each host's live hook runtime.
