---
name: agent-guard
description: Scan git diffs for secret leaks, skipped tests, dangerous commands, swallowed errors, and scope drift before committing or opening a PR.
---

# agent-guard Skill

Run `agent-guard` before committing, pushing, or handing off any code changes.

## Commands

- Scan staged changes with structured JSON for agents:
  ```bash
  npx github:KRISHNA-MANOHAR123/diffguard-ai scan --staged --json
  ```
- Scan against a base branch with strict file scope:
  ```bash
  npx github:KRISHNA-MANOHAR123/diffguard-ai scan --base origin/main --allow "src/**" --json
  ```
- Initialize `.agent-guard.json` and install a pre-commit hook:
  ```bash
  npx github:KRISHNA-MANOHAR123/diffguard-ai init --hook
  ```

## Resolution Rule

- Never commit raw secrets; remove them and read from environment variables.
- Never silence failing tests with `test.skip`, `t.Skip`, `@pytest.mark.skip`, or `#[ignore]`.
- Revert unintended edits to protected paths (`.github/workflows/**`, `.env*`, migrations, lockfiles).
