# Implementation Plan

1. **Completed:** Secret detection & full-line/multiline redaction, test-file scanning, strict diff parsing, path security, exit codes `0–4`.
2. **Completed:** Expanded test-integrity engine (`deleted-file`, `renamed-away`, skips, `.only`, removed assertions, silenced checkers, fake CI success, relaxed TS/coverage configs).
3. **Completed:** `PolicyV1` validation, `TaskScope`, `AuditLog` hash chain, `assessRisk`, Terminal/JSON/MD/HTML/SARIF reports, cross-platform CI matrix.
4. **This pass:**
   - Safe shell command tokenizer & operator analysis in `src/auth.ts`.
   - `src/verify.ts` + `agent-guard verify` CLI command.
   - Real runnable Claude Code hook adapter (`plugins/claude/hook.mjs`).
   - Zero-dep JSON-RPC 2.0 stdio MCP server (`src/mcp.ts`).
   - GitHub issue & PR templates.
   - Automated tests (`src/agent-guard-v4.test.ts`).
5. **Next (requires authorization / external steps):**
   - Pin third-party GitHub Action commit SHAs.
   - Decide npm package rename (`diffguard-ai`, `patchguard-cli`, or `agent-diffguard`).
   - Expand `eval/` with anonymized real-world agent PR diffs.
   - Commit/push changes when approved.
