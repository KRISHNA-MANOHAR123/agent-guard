# Security Model & Known Limitations

## Guarantees

1. **Redacted-by-default output:** `redactAllSecrets()` masks all secret-rule matches on a line before constructing any snippet, terminal line, JSON field, Markdown table, HTML report, SARIF message, or audit event.
2. **Multiline private-key tracking:** Lines between `BEGIN ... PRIVATE KEY` and `END ... PRIVATE KEY` are replaced with `[REDACTED PRIVATE KEY BLOCK]`.
3. **Test files are scanned for secrets:** Secret rules run on both production and test files.
4. **Tamper-resistant guard:** `scope/config-tamper` cannot be silenced by setting `"failOn": "none"` or `"disabledRules": ["scope/config-tamper"]`, nor via inline suppression (`scope/protected-path`, `scope/binary-diff`, and `scope/outside-allowlist` are likewise non-disableable). When `--base` or `--staged` is passed, the CLI loads `.agent-guard.json` strictly from the base ref / `HEAD`.
5. **Binary-diff & NUL-byte hardening:** Diffs pass `-a --no-textconv`, `.gitattributes` and `.git/info/attributes` are protected paths, non-media binary diff markers emit `scope/binary-diff`, and untracked files with NUL bytes are still scanned as text.
6. **Hook & MCP trust boundaries:** `plugins/claude/hook.mjs` scans proposed `Write`/`Edit`/`MultiEdit`/`NotebookEdit` content with `ignore: []`, and MCP `authorize_command` strips caller-supplied `humanApproved: true`.
7. **Output sanitization:** Terminal and Markdown outputs strip C0/C1 control characters and ANSI escape sequences from filenames, messages, snippets, and suppressions.
8. **Fail-closed authorization:** `authorizeOperation()` returns `DENY` on invalid input or evaluator errors, and never executes shell commands.
9. **Explicit exit codes:** `0` clean, `1` findings, `2` invalid config/args, `3` scanner/git failure, `4` internal error.

## Explicit Limitations

- Diff scanning **cannot** intercept shell commands or file reads before they happen.
- Regex-based rules trade some precision/recall compared to full language AST parsers (used to preserve zero runtime dependencies).
- Local audit logs cannot protect themselves against an attacker who controls the host filesystem.
- Symlinks pointing outside the repository are skipped during untracked-file scanning (`lstatSync`), but callers embedding library APIs must validate realpaths before disk access.
