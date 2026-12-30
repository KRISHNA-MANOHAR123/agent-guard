# Agent Guard — Reconciled Audit Status

Date: 2026-12-30  
Version: `2.0.0` (package `agent-guard-cli`)  
Runtime dependencies: `0`

## Fixed Findings (Committed & Tested)

| ID | Severity | Fix Summary | Evidence |
|---|---|---|---|
| AG-01 | Critical | `redactAllSecrets()` masks all secrets per line before output | `src/agent-guard.test.ts`, `src/action-security.test.ts` |
| AG-02 | Critical | Secret rules scan both production and test files | `src/agent-guard-v2.test.ts` |
| AG-03 | Critical | Multiline private-key blocks redacted (`[REDACTED PRIVATE KEY BLOCK]`) | `src/agent-guard-v2.test.ts`, `src/action-security.test.ts` |
| AG-04 | Critical | Added `secret/connection-string` & `secret/auth-header` | `src/agent-guard-v2.test.ts` |
| AG-05 | High | `scope/protected-path` defaults to `high` | `src/agent-guard-v2.test.ts` |
| AG-06 | High | Untracked files scanned on default working-tree scan (symlinks skipped) | `src/agent-guard.test.ts` |
| AG-07 | High | Deleted & renamed-away test files caught before `config.ignore` | `src/agent-guard.test.ts`, `src/agent-guard-v3.test.ts` |
| AG-08 | High | Base-commit config authority in `--base` mode; `scope/config-tamper` covers all policy keys | `src/agent-guard-v3.test.ts` |
| AG-09 | High | `action.yml` passes all inputs via `env:` with strict allowlist validation | `src/action-security.test.ts` |
| AG-10 | High | `actions/checkout` & `actions/setup-node` pinned to immutable 40-char SHAs; `contents: read` | `.github/workflows/ci.yml`, `action.yml` |
| AG-11 | High | Quoted UTF-8 filenames, CRLF, and strict malformed-diff errors (`exit 3`) | `src/agent-guard-v2.test.ts` |
| AG-12 | High | `validateSafeRelativePath()` & `validateGlobPattern()` reject traversal, drive paths, null bytes | `src/agent-guard-v2.test.ts` |
| AG-13 | High | Explicit exit codes `0`–`4` | `src/cli.ts`, `src/types.ts` |
| AG-14 | Medium | Expanded test-integrity engine (`removed-assertion`, `checker-silenced`, `fake-success`, `config-weakened`, `ci-step-removed`) | `src/agent-guard-v2.test.ts`, `src/agent-guard-v4.test.ts` |
| AG-15 | Medium | Inline waivers require reason, blocked on `critical` / `config-tamper`, shown in SARIF | `src/agent-guard-v3.test.ts` |
| AG-16 | Medium | `PolicyV1` validation, profiles, and migration (`src/policy.ts`) | `src/agent-guard-v2.test.ts` |
| AG-17 | Medium | `TaskScope` & strict fail-closed `authorizeOperation()` + `parseShellCommand()` | `src/agent-guard-v4.test.ts`, `src/remediation.test.ts` |
| AG-18 | Medium | Durable append-only JSONL `AuditLog` with SHA-256 chain verification on load | `src/audit-durable.test.ts` |
| AG-19 | Medium | Terminal, JSON, Markdown, escaped HTML, and SARIF 2.1.0 reports | `src/action-security.test.ts`, `src/remediation.test.ts` |
| AG-20 | High | Claude Code hook resolves absolute paths & blocks repo escapes | `plugins/claude/hook.mjs`, `src/agent-guard-v4.test.ts` |
| AG-21 | Low | 3-OS CI matrix (Ubuntu, Windows, macOS; Node 20 & 22) | `.github/workflows/ci.yml` |
| AG-22 | Low | `package.json` & `package-lock.json` synced to `2.0.0`; `npm ci` verified | `src/remediation.test.ts` |

## Open Findings
- **Medium:** Bare `npx agent-guard` collides with an unrelated npm package (`dipampaul17/AgentGuard`). Use `npx github:KRISHNA-MANOHAR123/agent-guard` until renamed (`diffguard-ai`, `patchguard-cli`, `agent-diffguard`).
- **Low:** Gemini CLI, OpenAI Codex, Cursor, and OpenCode integrations are manifest/config-based and have not been tested inside live client binaries.
- **Low:** `eval/benchmark.mjs` uses a small synthetic corpus (`28` cases), not real-world PR diffs.

## Accepted Risks & Architectural Limits
- Post-change diff scanning cannot intercept shell commands before execution; pre-execution enforcement requires hooking into the host agent boundary.
- `parseShellCommand()` is conservative token/operator analysis, not an OS sandbox or container.
- Local JSONL audit logs are tamper-evident, not tamper-proof against an attacker controlling the host filesystem.
