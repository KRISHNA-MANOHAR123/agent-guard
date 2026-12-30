# Gemini CLI Extension — `agent-guard`

This repository ships a Gemini CLI extension manifest at `gemini-extension.json`, local defaults at `.gemini/config.json`, and context instructions at `GEMINI.md`.

## Included
- **`gemini-extension.json`**: Extension manifest pointing to `GEMINI.md` and `./commands`.
- **`GEMINI.md`**: Pre-commit and pre-PR self-check instructions.
- **`commands/guard.md`** & **`commands/guard-init.md`**: Reusable command prompts.

## Usage
Install or link this repo as a Gemini CLI extension, then run `/guard` before committing changes.
