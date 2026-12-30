# Agent Guard 3.0 — Progress Log

## Completed (Local — Uncommitted, Not Pushed)

### Phase 1 — Known Failures & Bypass Fixes
- [x] `package.json`: Added `"prepare": "npm run build"` so `npx github:KRISHNA-MANOHAR123/agent-guard` builds `dist/cli.js` on install. *(Not yet verified from an empty folder after push because nothing is pushed yet.)*
- [x] `src/cli.ts`: In `--base` mode, never falls back to PR working-tree `.agent-guard.json`; falls back strictly to `DEFAULT_CONFIG` if base commit has no config.
- [x] `src/scanner.ts`: Added `test/renamed-away` detection **before** `config.ignore` filtering (catches test files renamed to non-test paths or into ignored paths like `dist/`).
- [x] `src/scanner.ts`: Broadened `scope/config-tamper` to flag modifications to `failOn`, `disabledRules`, `ignore`, `protectedPaths`, `allow`, `maxFiles`, and `maxLines` in `.agent-guard.json`.
- [x] `src/scanner.ts`: Blocked inline waivers (`agent-guard-ignore:`) from silencing `critical` findings (secrets / destructive commands) or `scope/config-tamper`.
- [x] `src/scanner.ts`: Expanded `test/config-weakened` to detect relaxed TypeScript settings (`strictNullChecks`, `noImplicitAny`, `strictFunctionTypes`, `noUnusedLocals`, `noUnusedParameters`) and lowered numeric coverage thresholds (`branches`, `functions`, `lines`, `statements`).
- [x] `src/report.ts`: Included active waivers in SARIF `runs[0].properties.suppressions`.
- [x] `src/agent-guard-v3.test.ts`: 7 new regression tests — reproduced **0/7 passing** before fixes, **7/7 passing** after fixes.

### Phase 2 — Per-Rule Accuracy Measurement
- [x] `eval/benchmark.mjs`: Upgraded to corpus `2.0` (`28` synthetic cases: `20` bad, `8` clean) reporting per-rule `catches`, `misses`, and `falseAlarms`.
- [x] Latest local run (`win32`, Node `v26.15.1`): `38/38` unit/CLI tests passed; benchmark `20 TP, 0 FP, 8 TN, 0 FN` in `31.65 ms` (`6.36 MB` heap).

## Remaining (Phase 3 — Not Yet Started)
- [ ] Live `npx github:KRISHNA-MANOHAR123/agent-guard` verification from an empty folder after push.
- [ ] `agent-guard verify` command comparing test runner count against base commit.
- [ ] Verified runtime hooks for Claude Code / Gemini CLI / Codex.
- [ ] PR comment output step in GitHub Action (`action.yml`).
- [ ] Optional standalone MCP server package (keeping core zero-dep).
- [ ] Third-party GitHub Action SHA pinning.
- [ ] Larger real-world anonymized PR corpus for accuracy tuning.
- [ ] Final README sync after Phase 3.
