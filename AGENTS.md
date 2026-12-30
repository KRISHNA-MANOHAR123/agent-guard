# agent-guard Instructions for Codex & Cross-Agent Workflows

Use `agent-guard` as your pre-commit and pre-PR safety gate:

```bash
npx agent-guard scan --staged --json
```

For scoped tasks, pass `--allow` so edits stay strictly within the requested directories:

```bash
npx agent-guard scan --base origin/main --allow "src/**" --json
```

Do not disable rules or skip tests to silence findings—fix the root cause instead.
