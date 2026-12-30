# agent-guard Instructions for Gemini CLI

Before committing, pushing, or finishing a code change, run:

```bash
npx github:KRISHNA-MANOHAR123/diffguard-ai scan --staged --json
```

If `passed` is `false`:
1. Inspect every finding in `findings[]` (`ruleId`, `file`, `line`, `message`, `suggestion`).
2. Fix the root cause (remove/rotate secrets, fix failing tests instead of skipping, revert out-of-scope edits).
3. Re-run `npx github:KRISHNA-MANOHAR123/diffguard-ai scan --staged --json` until `passed` is `true`.
