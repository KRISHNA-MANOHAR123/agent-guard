# Changelog — DiffGuard (`diffguard-ai`)

## 2.0.0 — 2026-12-30

### Security
- Renamed repository and npm package to **`diffguard-ai`** (short alias `dg`; legacy `agent-guard` alias preserved) to eliminate collision with unrelated `agent-guard` npm package.
- Full-line secret redaction (`redactAllSecrets()`), multiline private-key block tracking, test-file secret scanning, connection strings, `Authorization` headers, and unquoted env assignments.
- Base-commit config authority in `--base` mode; `scope/config-tamper` covers all policy keys and cannot be silenced by `failOn: "none"` or inline waivers.
- Hardened `action.yml` with `env:` inputs, strict allowlist validation, zero `eval`, minimal `contents: read` permission, and immutable 40-char commit SHAs for `actions/checkout` and `actions/setup-node`.
- Hardened `authorizeOperation()` runtime input validation and `parseShellCommand()` (unclosed quotes, background `&`, redirections, CRLF, substitution).
- Fixed Claude Code hook (`plugins/claude/hook.mjs`) absolute-path and repo-escape handling.
- Durable append-only JSONL `AuditLog` with SHA-256 chain integrity, duplicate ID detection, write-failure rollback, and refusal to append onto broken chains.
- HTML escaping verified against XSS payloads across reports.

### Added
- `agent-guard verify` / `dg verify` (`node --test` count and skip verification).
- Zero-dependency stdio MCP server (`src/mcp.ts`) with `scan_diff`, `check_policy`, `authorize_command`, `inspect_scope`, `generate_report`, and `get_security_status`.
- `PolicyV1` validation/migration, `TaskScope` expiry/revocation, deterministic `assessRisk` with critical override, and 5 report formats (Terminal, JSON, Markdown, escaped HTML, SARIF 2.1.0).
- Cursor (`.cursor/`) and OpenCode (`opencode.json`) MCP config templates.
- Cross-platform CI matrix (Ubuntu, Windows, macOS; Node 20 & 22) and synthetic benchmark corpus v2.0.

## 0.1.0
- Initial CLI, GitHub Action, rules engine, and GitHub Pages site.
