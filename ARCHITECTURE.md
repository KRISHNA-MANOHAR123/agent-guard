# Agent Guard — Architecture

Agent Guard is a **zero-runtime-dependency, local-first security and authorization layer** for AI coding agents.

## Four Distinct Security Layers

1. **Static Code & Git-Diff Inspection (`src/diff.ts`, `src/rules.ts`, `src/scanner.ts`):** Parses unified Git diffs (including quoted UTF-8 paths, CRLF, renames, deletions, and untracked files), scans both production and test files for secrets, checks test integrity, detects config tampering, and redacts sensitive material before output.
2. **Pre-Execution Command Authorization (`src/auth.ts`, `src/scope.ts`, `plugins/claude/hook.mjs`, `src/mcp.ts`):** Evaluates structured tool-call metadata and parsed command tokens **before** execution (returning `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`). Fails closed on missing context or evaluator errors.
3. **Test Execution Verification (`src/verify.ts`):** Runs the project's test runner (`node --test`), parses total/pass/fail counts, and fails if any test fails or if fewer tests ran than expected (`--min-tests`).
4. **Post-Execution Auditing & Reporting (`src/audit.ts`, `src/risk.ts`, `src/format.ts`, `src/report.ts`):** Produces deterministic risk scores (with critical override), append-only SHA-256 hash-chained audit logs, and reports in Terminal, JSON, Markdown, escaped HTML, and SARIF 2.1.0.

## Runtime Boundaries

- Diff scanning **cannot** block a shell command before it executes.
- Pre-execution blocking requires hooking into the host agent's tool-dispatch boundary (e.g., `plugins/claude/hook.mjs` or `src/mcp.ts`).
- Core library remains **zero runtime dependencies**.
