# Security Model & Known Limitations

## Guarantees

1. **Redacted-by-default output:** `redactAllSecrets()` masks all secret-rule matches on a line before constructing any snippet, terminal line, JSON field, Markdown table, HTML report, SARIF message, or audit event.
2. **Multiline private-key tracking:** Lines between `BEGIN ... PRIVATE KEY` and `END ... PRIVATE KEY` are replaced with `[REDACTED PRIVATE KEY BLOCK]`.
3. **Test files are scanned for secrets:** Secret rules run on both production and test files.
4. **Tamper-resistant guard:** `scope/config-tamper` cannot be silenced by setting `"failOn": "none"` in `.agent-guard.json`, nor via inline suppression. When `--base` is passed, the CLI attempts to load `.agent-guard.json` from the base ref.
5. **Fail-closed authorization:** `authorizeOperation()` returns `DENY` on invalid input or evaluator errors, and never executes shell commands.
6. **Explicit exit codes:** `0` clean, `1` findings, `2` invalid config/args, `3` scanner/git failure, `4` internal error.

## Explicit Limitations

- Diff scanning **cannot** intercept shell commands or file reads before they happen.
- Regex-based rules trade some precision/recall compared to full language AST parsers (used to preserve zero runtime dependencies).
- Local audit logs cannot protect themselves against an attacker who controls the host filesystem.
- Symlinks pointing outside the repository are skipped during untracked-file scanning (`lstatSync`), but callers embedding library APIs must validate realpaths before disk access.
