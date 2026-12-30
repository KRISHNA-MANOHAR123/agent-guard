# Agent Guard — Repository Audit

Date: 2026-12-30  
Workspace: `KRISHNA-MANOHAR123/agent-guard`  
Baseline HEAD: `00b67f0` (plus uncommitted `docs/index.html` liquid-silk shader redesign)  
Runtime dependencies in `package.json`: `0`

## Audit Summary by Severity

| ID | Severity | Area | Status | Notes |
|---|---|---|---|---|
| A-01 | Critical | `package.json` (`prepare` script) | Fixed (`37f6ba2`) | Verified `npx github:KRISHNA-MANOHAR123/agent-guard scan --help` exits `0` from empty folder. |
| A-02 | Critical | `src/cli.ts` (`--base` config loading) | Fixed (`37f6ba2`) | Never falls back to PR working-tree `.agent-guard.json` when base lacks config. |
| A-03 | Critical | `src/rules.ts`, `src/scanner.ts` (redaction) | Fixed (`d22f932`) | `redactAllSecrets()` + multiline private-key block redaction + test-file secret scanning. |
| A-04 | High | `src/scanner.ts` (`test/renamed-away`, `scope/config-tamper`) | Fixed (`37f6ba2`) | Checked before `config.ignore`; inline waivers blocked on `critical` findings. |
| A-05 | High | `src/auth.ts` (command authorization) | Upgraded in this pass | Needs structured shell-operator & argument-boundary analysis (no naive substring matching). |
| A-06 | High | Runtime agent hooks | Upgraded in this pass | Adds real runnable `plugins/claude/hook.mjs` reading Claude Code JSON hook stdin. |
| A-07 | Medium | Test execution verification (`verify`) | Added in this pass | Adds `src/verify.ts` and `agent-guard verify` for `node --test` count & exit checks. |
| A-08 | Medium | MCP server integration | Added in this pass | Adds zero-dep JSON-RPC 2.0 stdio server (`src/mcp.ts`) exposing validated tools. |
| A-09 | Medium | GitHub Action third-party SHA pinning | Open | `action.yml` & `.github/workflows/ci.yml` still use `@v4` tags. |
| A-10 | Medium | npm package name collision | Open | Bare `npx agent-guard` points to unrelated package; requires user rename decision. |
| A-11 | Low | Issue & PR templates | Added in this pass | Adds bug/feature YAML forms and PR template. |
| A-12 | Informational | Real-world PR evaluation corpus | Open | `eval/benchmark.mjs` uses synthetic corpus v2.0 (`28` cases). |
