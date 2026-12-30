# Contributing to `agent-guard`

Thanks for helping make AI coding workflows safer!

## Local Setup

```bash
git clone https://github.com/KRISHNA-MANOHAR123/diffguard-ai.git
cd diffguard-ai
npm install
npm run typecheck
npm test
```

## Guidelines

- Keep **zero runtime dependencies** in `package.json`.
- Add unit tests in `src/agent-guard.test.ts` for every new rule, flag, or bug fix.
- Never commit real secret keys in tests—assemble synthetic values via string concatenation.
- Run `npm run typecheck` and `npm test` before opening a PR.
- Keep diffs small and focused (dogfood `agent-guard` on your own changes!).
