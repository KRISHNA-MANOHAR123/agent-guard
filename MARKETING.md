# Organic Launch & Growth Kit for `agent-guard`

> Everything below is ready for you to review and post from your own accounts. Zero spam, zero fake stars—focus on real developer pain points and crisp before/after demos.

## 1. Show HN (Hacker News)
**Title:** `Show HN: agent-guard – Zero-dependency diff guard for AI coding agents`

**Body:**
```text
I built agent-guard after catching autonomous coding agents silently adding
`test.skip()`, leaving empty `catch {}` blocks, editing `.github/workflows/`,
and nearly committing hardcoded tokens.

It is a zero-dependency TypeScript/Node CLI that inspects `git diff` (staged,
commit range, or `--stdin`) in <1s and exits 1 on critical/high findings:

- Secrets (OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, private keys, JWTs)
  — automatically redacted in both terminal and JSON output
- Test weakening (`test.skip`, `t.Skip`, `@pytest.mark.skip`, `#[ignore]`)
- Destructive patterns (`rm -rf /`, `git push --force`, `DROP TABLE`, `eval`,
  interpolated `exec()`)
- Scope drift (edits outside `--allow` globs, protected paths, diff size caps)
- Swallowed errors and leftover debug statements

It also ships with a composite GitHub Action and `--json` mode designed so an
agent can read the findings and fix them itself before asking for review.

Repo: https://github.com/KRISHNA-MANOHAR123/agent-guard
3D Demo: https://krishna-manohar123.github.io/agent-guard/

Would love feedback on false positives and which rules you want next!
```

## 2. Reddit (`r/commandline`, `r/ClaudeAI`, `r/LocalLLaMA`, `r/typescript`)
**Title:** `I built a zero-dependency pre-commit & PR guard that catches AI agent secret leaks, skipped tests, and scope drift`

Lead with the 3-line install (`npx github:KRISHNA-MANOHAR123/agent-guard init --hook`), include the redacted terminal output screenshot, and ask readers which agent-specific mistakes annoy them most.

## 3. X / Twitter Launch Thread
1. AI coding agents are scary fast—until one quietly slips `test.skip()` into a passing PR or touches `.github/workflows/`.
   So I built **agent-guard**: a zero-dependency safety & scope guard for any AI coding agent.
   https://github.com/KRISHNA-MANOHAR123/agent-guard
2. What it catches in `<1s` on every `git diff`:
   - API keys & private keys (auto-redacted)
   - Skipped tests (JS, Python, Go, Rust)
   - Destructive commands & `eval` / shell interpolation
   - Protected paths & edits outside `--allow`
3. Built for humans *and* agents: `--json` gives structured findings with exact fix suggestions so Claude Code / Codex / Gemini CLI can self-correct before committing.
4. One command to add a pre-commit hook: `npx github:KRISHNA-MANOHAR123/agent-guard init --hook` — or drop the GitHub Action into CI. Live 3D page: https://krishna-manohar123.github.io/agent-guard/

## 4. High-Leverage `awesome-*` Lists to Submit PRs To
- `awesome-ai-coding` / `awesome-claude-code` / `awesome-mcp-servers` (only if matching each list's contribution rules)
- `awesome-cli-apps` / `awesome-static-analysis` / `awesome-pre-commit`
- Always read each repo's `CONTRIBUTING.md` first and submit one clean, concise PR.
