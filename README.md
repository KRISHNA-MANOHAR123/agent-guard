<div align="center">

# DiffGuard (`diffguard-ai`)

**The Safety and Authorization Layer for AI Coding Agents.**  
*Trust the changes. Not just the agent.*

![CI](https://github.com/KRISHNA-MANOHAR123/diffguard-ai/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Runtime Deps: 0](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)
![Tests: 61/61](https://img.shields.io/badge/tests-61%2F61%20passing-success.svg)

[Live Site](https://krishna-manohar123.github.io/diffguard-ai/) &middot; [Quick Start](#quick-start) &middot; [CLI Reference](#what-it-checks) &middot; [Security Model](docs/SECURITY_MODEL.md)

<br />

<img src="docs/assets/preview.png" alt="DiffGuard live website preview" width="880" />

</div>

*(Formerly `agent-guard-cli` — keeps the `agent-guard` CLI alias and `.agent-guard.json` config for backward compatibility.)*

> **Important package-name notice:** Do **not** run bare `npx agent-guard` — that npm name belongs to an unrelated project. `diffguard-ai` is not yet published on npm, so run it directly via GitHub: `npx github:KRISHNA-MANOHAR123/diffguard-ai scan`.

## Quick Start

```sh
# Run directly via GitHub (no install required):
npx github:KRISHNA-MANOHAR123/diffguard-ai scan

# Or after local install / npm link, use the short `dg` alias:
dg                  # scan working tree + untracked files
dg --staged         # scan staged changes only
dg init --hook      # create .agent-guard.json + git pre-commit hook
dg verify           # run node --test and verify test count
dg mcp              # start zero-dependency stdio MCP server
```

### Example Output

```text
$ dg --base origin/main

CRITICAL  secret/aws-access-key   src/aws.ts:4
          Possible AWS access key ID detected in added code.
          > const key = "AKIA***LE";

HIGH      test/renamed-away       dist/auth.test.ts:1
          Test file renamed away from test path (src/auth.test.ts -> dist/auth.test.ts).

FAIL  2 finding(s) | risk: 60/100 (critical)  (exit 1)
```

## What It Checks

- **Secrets (production AND test files):** OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google keys, JWTs, multiline private-key blocks, credentialed database/service connection strings, `Authorization: Bearer/Basic` headers, quoted assignments, and unquoted `DB_PASSWORD=...` assignments — all masked before output via `redactAllSecrets()`.
- **Test Integrity:** Deleted test files, renamed-away test files (checked before `config.ignore`), newly added skips (`.skip`, `.todo`, `@pytest.mark.skip`, `t.Skip`, `#[ignore]`), exclusive tests (`.only`, `fit`, `fdescribe`), removed assertions, silenced typecheckers/linters (`@ts-ignore`, `@ts-nocheck`, `eslint-disable`, `# type: ignore`, `# noqa`, `// nolint`), fake success (`|| true`, `continue-on-error: true`), relaxed TS/coverage thresholds, and removed CI test steps.
- **Dangerous Operations:** `rm -rf /`, `rm -fr /`, `rm -r -f /`, `DROP TABLE`, `TRUNCATE TABLE`, `eval()`, `new Function()`, `dangerouslySetInnerHTML`, `chmod 777`, `git push --force`, interpolated shell `exec()`.
- **Scope & Tamper Resistance:** `scope/protected-path` defaults to `high`, explicit `--allow` globs, `.agent-guard.json` tampering across all policy keys can never silence itself, and `--base` loads config strictly from the base commit.
- **Inline Suppressions:** Allow one non-critical finding with a mandatory reason: `// agent-guard-ignore: <ruleId> reason: <explanation>`. Blocked on `critical` findings and `scope/config-tamper`, and always shown in reports (including SARIF).

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean scan (no findings at or above threshold) |
| `1` | Security or policy findings detected |
| `2` | Invalid CLI arguments or configuration |
| `3` | Scanner or git execution failure (including malformed diffs) |
| `4` | Unexpected internal error |

## Documentation

- [Audit Report](AUDIT.md) &middot; [Historical Audit Reconciliation](docs/AGENT_GUARD_2_AUDIT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security Model & Limitations](docs/SECURITY_MODEL.md)
- [Security Review](SECURITY_REVIEW.md)
- [Policy Engine](docs/POLICY_ENGINE.md)
- [Agent Integrations](docs/AGENT_INTEGRATIONS.md)
- [Benchmarks](docs/BENCHMARKS.md)
- [FAQ](docs/FAQ.md)
- [Changelog](CHANGELOG.md) &middot; [Release Notes v2.0.0](RELEASE_NOTES_v2.0.0.md)
- [Roadmap](ROADMAP.md)
- [Code of Conduct](CODE_OF_CONDUCT.md) &middot; [Contributing](CONTRIBUTING.md) &middot; [Security Policy](SECURITY.md)

## Known Limitations

- Post-change diff scanning **cannot** prevent an agent from executing a shell command or reading a secret before the diff is created.
- `parseShellCommand()` is conservative token analysis, not an OS-level sandbox.
- Local JSONL audit logs are tamper-evident (SHA-256 hash-chained), not tamper-proof against host root/write access.
- Gemini CLI, Codex, Cursor, OpenCode, and external MCP clients have not yet been verified inside live desktop/CLI apps.

## License

MIT © 2026 PAYYAVULA KRISHNA MANOHAR
