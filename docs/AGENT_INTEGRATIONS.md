# Agent Integrations

| Agent | Manifest / File | Integration Boundary | Status |
|---|---|---|---|
| Claude Code | `.claude-plugin/plugin.json`, `commands/guard*.md`, `CLAUDE.md` | Post-change CLI command / slash command | Manifest present; runtime execution-time hook not yet wired to `authorizeOperation()` |
| Gemini CLI | `gemini-extension.json`, `.gemini/config.json`, `GEMINI.md` | Post-change CLI command / extension manifest | Manifest present; post-change scan only |
| OpenAI Codex | `AGENTS.md`, `skills/agent-guard/SKILL.md`, `.well-known/ai-plugin.json` | Post-change CLI skill instructions | Manifest present; post-change scan only |
| GitHub Actions | `action.yml` | CI pull-request diff scan (`env:`-safe inputs, SARIF output) | Implemented |

> **Important:** None of the bundled plugin manifests currently enforce execution-time command blocking. They invoke Agent Guard as a post-change diff scanner unless a host explicitly calls `authorizeOperation()` at its tool-dispatch boundary.
