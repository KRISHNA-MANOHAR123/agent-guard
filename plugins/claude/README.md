# Claude Code Hook Setup (`diffguard-ai`)

`plugins/claude/hook.mjs` is a runnable hook adapter for Claude Code that enforces checks using `DEFAULT_CONFIG` (it never reads uncommitted `.agent-guard.json`).

## What It Blocks

- **`PreToolUse` (`Bash`)**: Evaluates shell commands through `authorizeOperation()` before execution.
- **`PreToolUse` (`Write` / `Edit` / `MultiEdit`)**: Blocks edits outside the repo boundary, edits to protected paths (e.g. `.agent-guard.json`, `.github/workflows/**`), and proposed content containing secrets, skipped/focused tests (`test.skip`, `test.only`, `this.skip()`, `xfail`), or dangerous operations.
- **`Stop`**: Scans `git diff HEAD` before Claude finishes. If any finding remains, exits with code `2` and feeds the findings back to stderr so the agent must fix them before completing.

Exit codes follow Claude Code's hook contract:
- `0`: allow
- `2`: block (stderr message is returned to Claude)

## Setup

First build the package (`npm run build` in this repo), then add this to `.claude/settings.json` in your project (adjust the path to `hook.mjs`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "node /path/to/diffguard-ai/plugins/claude/hook.mjs"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "node /path/to/diffguard-ai/plugins/claude/hook.mjs"
          }
        ]
      }
    ]
  }
}
```

Optional: set `AGENT_GUARD_AUDIT_LOG=/path/to/audit.jsonl` in the environment to record hook decisions in a SHA-256 hash-chained JSONL audit log.

## End-to-End Check

Run the automated end-to-end test covering `Write` (skipped test blocked), `Edit` (fix allowed), `MultiEdit` (`.only` blocked), and `Stop` (uncommitted skipped test blocked until fixed):

```sh
npm test
```

> **Note:** This hook only intercepts tool calls inside Claude Code when configured in `.claude/settings.json`. It is not an OS sandbox.
