# Architecture — Agent Guard 2.0

Agent Guard is a zero-runtime-dependency TypeScript package organized into clean, independently testable layers:

```text
diff / tool request
       │
       ├── src/diff.ts      (strict unified diff parser, quoted UTF-8 paths, CRLF)
       ├── src/glob.ts      (safe relative path & glob validation)
       ├── src/policy.ts    (PolicyV1 schema validation, profiles, migration)
       │
       ▼
src/scanner.ts              (rules, multiline private keys, test integrity,
       │                     config-tamper guard, inline suppressions)
       ├── src/rules.ts     (secret, test-integrity, dangerous, error, debug rules)
       └── src/risk.ts      (deterministic risk score with critical override)
       │
       ├── src/format.ts    (human terminal & JSON output)
       ├── src/report.ts    (Markdown, escaped HTML, SARIF 2.1.0)
       │
       ├── src/scope.ts     (task-specific scope lock with expiry & revocation)
       ├── src/auth.ts      (ALLOW / DENY / REQUIRE_APPROVAL evaluator, fail-closed)
       └── src/audit.ts     (append-only SHA-256 hash-chained audit event log)
```

## Detection vs. Execution-Time Enforcement

- **Post-change detection (`scanDiff`):** Analyzes Git diffs after edits exist. Cannot prevent an agent from executing a shell command or reading a secret prior to the diff.
- **Execution-time authorization (`evaluateTaskScope` / `authorizeOperation`):** Designed to be called at an agent's tool-dispatch or filesystem boundary **before** executing an operation. Fails closed on errors or missing context.
