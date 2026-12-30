# Codex Plugin & Skill — `agent-guard`

Codex reads root `AGENTS.md` automatically and supports reusable skills under `skills/agent-guard/SKILL.md` as well as plugin discovery via `.well-known/ai-plugin.json`.

## Included
- **`AGENTS.md`**: Pre-commit and scoped `--allow` guardrails for Codex runs.
- **`skills/agent-guard/SKILL.md`**: Reusable agent skill definition.
- **`.well-known/ai-plugin.json`**: Manifest metadata for plugin registries.

## Usage
```bash
npx github:KRISHNA-MANOHAR123/diffguard-ai scan --base origin/main --allow "src/**" --json
```
