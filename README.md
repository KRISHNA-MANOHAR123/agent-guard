# agent-guard

[![CI](https://github.com/KRISHNA-MANOHAR123/agent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/KRISHNA-MANOHAR123/agent-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-C8FF00.svg)](./LICENSE)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-121212.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#)

**Zero-dependency safety, secret, test-integrity, and scope guard for AI coding agents.**

Works with **Claude Code**, **Codex**, **Gemini CLI**, **Cursor**, **OpenCode**, and any Git workflow. Runs in `<1s` on `git diff` with clean redacted terminal output for humans and structured `--json` output so agents can self-correct before committing or opening a PR.

- **Interactive 3D Site:** https://krishna-manohar123.github.io/agent-guard/
- **Zero runtime dependencies** — pure Node.js built-ins.

---

## Why `agent-guard`?

Autonomous coding agents are fast—and occasionally reckless. In a single run they can:
- Hardcode an API key or private token into a commit.
- Quietly silence a failing test with `test.skip`, `t.Skip`, `@pytest.mark.skip`, or `#[ignore]`.
- Slip in destructive commands (`rm -rf /`, `chmod 777`, `git push --force`, `DROP TABLE`).
- Swallow errors with empty `catch {}` blocks or leave `debugger` / `console.log` behind.
- Edit protected files (`.github/workflows/**`, `.env*`, migrations, lockfiles) outside their assigned scope.

`agent-guard` catches all of these on every diff—before they ever reach `main`.

---

## Quick Start

```bash
# Scan current working tree changes
npx agent-guard

# Scan staged changes before commit
npx agent-guard scan --staged

# Enforce strict scope (only allow edits under src/)
npx agent-guard scan --base origin/main --allow "src/**"

# Structured JSON output for AI coding agents
npx agent-guard scan --staged --json

# Generate .agent-guard.json and install a git pre-commit hook
npx agent-guard init --hook
```

---

## Example Output

### Terminal (human)

```text
CRITICAL secret/openai-key  src/client.ts:14
         Possible OpenAI API key detected in added code.
         > const apiKey = "sk-p***9z";
         Fix: Remove the key, rotate it immediately, and load it from an environment variable.

HIGH     test/js-skip  src/auth.test.ts:42
         Test was skipped or marked todo in added code.
         > test.skip("rejects expired tokens", () => {});
         Fix: Fix the underlying issue instead of disabling the test.

FAIL  2 finding(s) across 2 file(s) (+8/-2) [1 critical, 1 high, 0 medium, 0 low] (fail-on: high)
```

*(Secrets are automatically masked so `agent-guard` never leaks raw credentials into logs or agent context windows.)*

### JSON (for AI agents)

```json
{
  "passed": false,
  "failOn": "high",
  "summary": {
    "filesScanned": 2,
    "addedLines": 8,
    "deletedLines": 2,
    "totalFindings": 2,
    "bySeverity": { "critical": 1, "high": 1, "medium": 0, "low": 0 },
    "byCategory": {
      "secret": 1,
      "test-integrity": 1,
      "dangerous": 0,
      "debug": 0,
      "error-handling": 0,
      "scope": 0
    }
  },
  "findings": [
    {
      "ruleId": "secret/openai-key",
      "severity": "critical",
      "category": "secret",
      "file": "src/client.ts",
      "line": 14,
      "message": "Possible OpenAI API key detected in added code.",
      "snippet": "const apiKey = \"sk-p***9z\";",
      "suggestion": "Remove the key, rotate it immediately, and load it from an environment variable."
    }
  ]
}
```

---

## GitHub Action

Drop `agent-guard` into any pull request workflow:

```yaml
name: agent-guard
on: [pull_request]

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: KRISHNA-MANOHAR123/agent-guard@v0.1.0
        with:
          base: origin/${{ github.base_ref }}
          fail-on: high
```

---

## Configuration (`.agent-guard.json`)

Run `agent-guard init` to generate:

```json
{
  "failOn": "high",
  "maxFiles": 25,
  "maxLines": 800,
  "allow": [],
  "ignore": ["**/node_modules/**", "**/dist/**", "**/build/**", "**/*.min.js", "**/*.min.css"],
  "protectedPaths": [
    ".github/workflows/**",
    ".env*",
    "**/migrations/**",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "terraform/**"
  ],
  "disabledRules": []
}
```

---

## Built-in Rules

| Category | Severity | Examples |
| :--- | :--- | :--- |
| `secret` | `critical` / `high` | OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google keys, private keys, JWTs, hardcoded credential assignments (auto-redacted) |
| `test-integrity` | `high` | `test.skip`, `it.skip`, `xit`, `pytest.mark.skip`, `t.Skip`, `#[ignore]` |
| `dangerous` | `critical` / `high` | `rm -rf /`, `git push --force`, `DROP TABLE`, `TRUNCATE`, `eval`, `new Function`, `dangerouslySetInnerHTML`, `chmod 777`, shell `exec` template interpolation |
| `scope` | `high` / `medium` | Files outside `--allow`, protected paths (`.github/workflows/**`, `.env*`, migrations, lockfiles), `maxFiles` / `maxLines` limits |
| `error-handling` | `medium` | Empty `catch {}` blocks |
| `debug` | `medium` / `low` | `debugger`, `pdb.set_trace()`, `binding.pry`, `console.log()` in production code |

---

## Development

```bash
npm install
npm run typecheck
npm test
```

## Multi-Agent Plugin Structure

Follows standard 2026 repository conventions so `agent-guard` plugs directly into **Claude Code**, **Gemini CLI**, and **Codex**:

```text
agent-guard/
├── .claude-plugin/             # Claude Code plugin & marketplace manifests
├── .gemini/config.json         # Gemini CLI local extension config
├── gemini-extension.json       # Gemini CLI root extension manifest
├── .well-known/ai-plugin.json  # Plugin discovery manifest
├── commands/                   # Slash commands (/guard, /guard-init)
├── skills/agent-guard/         # Cross-agent SKILL.md
├── plugins/{claude,gemini,codex}/ # Harness-specific guides
├── CLAUDE.md · GEMINI.md · AGENTS.md
├── src/                        # Zero-dependency TypeScript CLI
├── docs/                       # 3D WebGL landing site (GitHub Pages)
└── action.yml                  # Reusable GitHub Action
```

## Contributing & Security

- Contributions are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md).
- To report a security issue, see [SECURITY.md](./SECURITY.md).
- Licensed under [MIT](./LICENSE).
