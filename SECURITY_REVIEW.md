# Security Review

Date: 2026-12-30

## Verified Mitigations
- **Redaction before serialization:** `redactAllSecrets()` runs on every snippet and audit record; multiline PEM blocks emit `[REDACTED PRIVATE KEY BLOCK]`.
- **Base-branch config authority:** `--base` loads `.agent-guard.json` strictly from `<base>:.agent-guard.json`, falling back to `DEFAULT_CONFIG` (never PR working tree).
- **Tamper resistance:** Any modification to `failOn`, `disabledRules`, `ignore`, `protectedPaths`, `allow`, `maxFiles`, or `maxLines` triggers non-suppressible `scope/config-tamper`.
- **Rename & ignore bypasses:** `test/renamed-away` executes before `config.ignore` filtering.
- **No shell execution in evaluators:** Neither `authorizeOperation()` nor `evaluateTaskScope()` executes shell commands.
- **Safe path validation:** `validateSafeRelativePath()` rejects `..`, absolute paths, Windows drive letters, UNC paths, and null bytes. Untracked file scans use `lstatSync` to skip symlinks.
- **Fail-closed authorization:** Errors or missing tool names return `DENY`.

## Open Security Items
- **Medium:** Third-party GitHub Actions (`actions/checkout@v4`, `actions/setup-node@v4`) are not yet pinned to full commit SHAs.
- **Medium:** Bare `npx agent-guard` collides with an unrelated npm package until renamed/published.
- **Informational:** Local JSONL/in-memory audit logs cannot resist an attacker with write access to the host filesystem.
- **Informational:** Command analysis inspects shell tokens and operators conservatively; it is not an OS-level sandbox or container.
