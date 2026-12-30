# DiffGuard (`diffguard-ai`)

*(Formerly `agent-guard-cli` — keeps the `agent-guard` CLI alias and `.agent-guard.json` config for backward compatibility.)*

**The Safety and Authorization Layer for AI Coding Agents.**  
*Trust the changes. Not just the agent.*

Agent Guard is a zero-runtime-dependency TypeScript CLI, library, and GitHub Action that catches secret leaks, skipped or weakened tests, silenced checkers, destructive commands, config tampering, and scope drift in AI-generated code changes.

> **Important package-name notice:** Do **not** run bare `npx agent-guard` — that npm name belongs to an unrelated project. Use `npx github:KRISHNA-MANOHAR123/diffguard-ai` until a unique npm package name is published.

## Quick Start (Short & Easy Commands)

```sh
# Short command after global install / npm link:
dg                  # scan working tree + untracked files
dg --staged         # scan staged changes only
dg init --hook      # create config + git pre-commit hook
dg verify           # run node --test and check test count

# Or run directly via GitHub without installing:
npx github:KRISHNA-MANOHAR123/diffguard-ai scan

# Scan staged changes only
npx github:KRISHNA-MANOHAR123/diffguard-ai scan --staged

# Scan a PR branch against origin/main with scope restrictions
npx github:KRISHNA-MANOHAR123/diffguard-ai scan --base origin/main --allow "src/**,tests/**"

# Output formats: human | json | markdown | html | sarif
npx github:KRISHNA-MANOHAR123/diffguard-ai scan --format sarif

# Validate a PolicyV1 file
npx github:KRISHNA-MANOHAR123/diffguard-ai policy validate --config .agent-guard-policy.json

# Initialize .agent-guard.json and optional git pre-commit hook
npx github:KRISHNA-MANOHAR123/diffguard-ai init --hook
```

## What It Checks

- **Secrets (production AND test files):** OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google keys, JWTs, multiline private-key blocks, credentialed database/service connection strings, `Authorization: Bearer/Basic` headers, quoted assignments, and unquoted `DB_PASSWORD=...` assignments — all masked before output via `redactAllSecrets()`.
- **Test Integrity:** Deleted test files, newly added skips (`.skip`, `.todo`, `@pytest.mark.skip`, `t.Skip`, `#[ignore]`), exclusive tests (`.only`, `fit`, `fdescribe`), removed assertions, silenced typecheckers/linters (`@ts-ignore`, `@ts-nocheck`, `eslint-disable`, `# type: ignore`, `# noqa`, `// nolint`), fake success (`|| true`, `continue-on-error: true`), and lowered strictness/coverage thresholds.
- **Dangerous Operations:** `rm -rf /`, `rm -fr /`, `rm -r -f /`, `DROP TABLE`, `TRUNCATE TABLE`, `eval()`, `new Function()`, `dangerouslySetInnerHTML`, `chmod 777`, `git push --force`, interpolated shell `exec()`.
- **Scope & Tamper Resistance:** `scope/protected-path` defaults to `high` severity (fails default `failOn: "high"`), explicit `--allow` globs, `.agent-guard.json` tampering (`"failOn": "none"` or disabled rules) can never silence itself, and `--base` loads `.agent-guard.json` from the base ref when available.
- **Inline Suppressions:** Allow one finding with a mandatory reason: `// agent-guard-ignore: <ruleId> reason: <explanation>`. All active suppressions are always printed in the report.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean scan (no findings at or above threshold) |
| `1` | Security or policy findings detected |
| `2` | Invalid CLI arguments or configuration |
| `3` | Scanner or git execution failure (including malformed diffs) |
| `4` | Unexpected internal error |

## Library APIs (Zero Runtime Dependencies)

- `scanDiff(diffText, config)` — diff scanner with risk assessment & suppressions
- `parseUnifiedDiffStrict(diffText)` / `unquoteGitPath(raw)` — hardened diff parsing
- `validateSafeRelativePath(p)` / `validateGlobPattern(g)` — path security
- `validatePolicy(obj)` / `migrateLegacyConfig(cfg)` — `PolicyV1` validation
- `evaluateTaskScope(scope, file)` — task-specific scope lock with expiry & revocation
- `authorizeOperation(req, scope)` — fail-closed `ALLOW` / `DENY` / `REQUIRE_APPROVAL` evaluator
- `AuditLog` — append-only SHA-256 hash-chained audit event recorder (JSON/MD/HTML export)
- `assessRisk(findings)` — deterministic risk score with critical override
- `formatMarkdown()`, `formatHtml()`, `formatSarif()` — multi-format reports

## Documentation

- [Audit Report](docs/AGENT_GUARD_2_AUDIT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security Model & Limitations](docs/SECURITY_MODEL.md)
- [Policy Engine](docs/POLICY_ENGINE.md)
- [Agent Integrations](docs/AGENT_INTEGRATIONS.md)
- [FAQ](docs/FAQ.md)
- [Changelog](CHANGELOG.md)
- [Roadmap](ROADMAP.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)

## Known Limitations

- Post-change diff scanning **cannot** prevent an agent from executing a shell command or reading a secret before the diff is created. Execution-time blocking requires integrating `authorizeOperation()` at the agent's tool-dispatch boundary.
- Regex-based detection trades some precision/recall compared to AST parsers to keep the core package zero-dependency.
- Local audit logs cannot protect themselves against an attacker who already has write access to the host filesystem.

## License

MIT © 2026 PAYYAVULA KRISHNA MANOHAR
