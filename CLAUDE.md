# agent-guard Instructions for Claude Code

Before completing any coding task or committing changes, run:

```bash
npx agent-guard scan --staged --json
```

When `passed` is `false`, address every `critical` and `high` finding (`secret/*`, `test/*`, `danger/*`, `scope/*`) before reporting done.
