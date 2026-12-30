# Claude Code Plugin — `agent-guard`

This repository ships a ready-to-use Claude Code plugin via `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json`.

## Included
- **`/guard`** (`commands/guard.md`): Scans staged/working changes with `--json` and fixes critical/high findings.
- **`/guard-init`** (`commands/guard-init.md`): Creates `.agent-guard.json` and installs the git pre-commit hook.
- **`skills/agent-guard/SKILL.md`**: Cross-agent safety instructions.
- **`CLAUDE.md`**: Root session rules for Claude Code.

## Validate Locally
```bash
claude plugin validate .
```
