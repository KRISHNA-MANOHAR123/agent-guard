# Roadmap

- Rename & publish under an available npm package name (candidates checked: `diffguard-ai`, `patchguard-cli`, `agent-diffguard`).
- Optional standalone MCP server package (`@.../mcp`) wrapping `authorizeOperation()`, `evaluateTaskScope()`, and `AuditLog` without adding runtime deps to core.
- Wire real execution-time hooks for Claude Code, Gemini CLI, and Codex once verified against each host's live hook runtime.
- Pin all third-party GitHub Actions to verified commit SHAs.
- Expand evaluation corpus with real anonymized open-source agent PR diffs.
