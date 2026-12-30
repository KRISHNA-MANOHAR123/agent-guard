import { test, describe } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuditLog } from "./audit.js";
import { DEFAULT_CONFIG } from "./config.js";
import { scanDiff } from "./scanner.js";
import { scanJsTsAddedCode, stripJsComments } from "./syntax.js";
import { parseTestOutput } from "./verify.js";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

describe("Syntax-aware JS/TS scanner", () => {
  test("catches bracket-notation skips, multi-line skips, and literal self-comparisons", () => {
    const diff = [
      "diff --git a/evasion.test.ts b/evasion.test.ts",
      "--- a/evasion.test.ts",
      "+++ b/evasion.test.ts",
      "@@ -1,1 +1,6 @@",
      '+test["skip"]("hidden", () => {});',
      "+it['only']('solo', () => {});",
      "+describe",
      '+  .skip("block", () => {});',
      "+expect(1).toBe(1);",
      "+assert.strictEqual(42, 42);",
      "",
    ].join("\n");

    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(res.passed, false);
    const ids = res.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("test/js-skip"), `expected test/js-skip in ${ids}`);
    assert.ok(ids.includes("test/js-only"), `expected test/js-only in ${ids}`);
    assert.ok(ids.includes("test/weak-assertion"), `expected test/weak-assertion in ${ids}`);
  });

  test("ignores evasion-like text inside JS/TS line and block comments", () => {
    const stripped = stripJsComments(
      '// test["skip"]("doc")\n/* expect(1).toBe(1) */\nconst ok = "test.skip";\n'
    );
    assert.equal(stripped.includes('test["skip"]'), false);
    assert.equal(stripped.includes("expect(1).toBe(1)"), false);
    assert.equal(stripped.includes("const ok"), true);

    const hits = scanJsTsAddedCode("clean.test.ts", [
      { line: 1, text: '// test["skip"]("example comment only")' },
      { line: 2, text: '/* it["only"]("example block comment") */' },
    ]);
    assert.equal(hits.length, 0);
  });
});

describe("AuditLog lockfile serialization", () => {
  test("serializes appends across fresh instances and removes lockfile afterward", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dg-lock-"));
    const logPath = path.join(dir, "audit.jsonl");
    try {
      const a = new AuditLog();
      const b = new AuditLog();
      a.appendToFile(logPath, {
        taskId: "t1",
        type: "authorization_decision",
        decision: "ALLOW",
        reason: "first",
      });
      // b starts empty (stale view) — withLock reloads disk tail before appending!
      b.appendToFile(logPath, {
        taskId: "t2",
        type: "authorization_decision",
        decision: "DENY",
        reason: "second",
      });

      assert.equal(fs.existsSync(`${logPath}.lock`), false);
      const loaded = AuditLog.loadFromFile(logPath);
      assert.equal(loaded.integrity.valid, true);
      assert.equal(loaded.log.getEvents().length, 2);
      assert.equal(loaded.log.getEvents()[0].taskId, "t1");
      assert.equal(loaded.log.getEvents()[1].taskId, "t2");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("reclaims a stale lockfile older than 10s", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dg-stale-"));
    const logPath = path.join(dir, "audit.jsonl");
    const lockPath = `${logPath}.lock`;
    try {
      fs.writeFileSync(lockPath, "99999\n0\n", "utf8");
      const old = new Date(Date.now() - 20_000);
      fs.utimesSync(lockPath, old, old);

      const log = new AuditLog();
      log.appendToFile(logPath, {
        taskId: "recovered",
        type: "task_started",
        decision: "ALLOW",
        reason: "reclaimed stale lock",
      });
      assert.equal(fs.existsSync(lockPath), false);
      const loaded = AuditLog.loadFromFile(logPath);
      assert.equal(loaded.integrity.valid, true);
      assert.equal(loaded.log.getEvents().length, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Multi-runner verify output parsers", () => {
  test("parses pytest, jest, vitest, and go test summaries", () => {
    const pytest = parseTestOutput("=== 12 passed, 2 skipped, 1 failed in 0.42s ===", "pytest");
    assert.deepEqual(pytest, {
      tests: 15,
      pass: 12,
      fail: 1,
      skipped: 2,
      cancelled: 0,
      todo: 0,
      parsed: true,
    });

    const jest = parseTestOutput("Tests:       1 skipped, 14 passed, 15 total", "jest");
    assert.equal(jest.parsed, true);
    assert.equal(jest.tests, 15);
    assert.equal(jest.pass, 14);
    assert.equal(jest.skipped, 1);

    const vitest = parseTestOutput(" Tests  8 passed (8)", "vitest");
    assert.equal(vitest.parsed, true);
    assert.equal(vitest.tests, 8);
    assert.equal(vitest.pass, 8);

    const go = parseTestOutput(
      "--- PASS: TestAdd (0.00s)\n--- PASS: TestSub (0.00s)\n--- SKIP: TestNet (0.00s)\n",
      "go"
    );
    assert.deepEqual(go, {
      tests: 3,
      pass: 2,
      fail: 0,
      skipped: 1,
      cancelled: 0,
      todo: 0,
      parsed: true,
    });

    assert.equal(parseTestOutput("random text", "pytest").parsed, false);
    assert.equal(parseTestOutput("random text", "go").parsed, false);
  });
});

describe("Integration manifests consistency", () => {
  test("plugin and MCP JSON manifests are valid JSON without stale repo URLs", () => {
    const candidates = [
      ".claude-plugin/plugin.json",
      ".well-known/ai-plugin.json",
      ".cursor/mcp.json",
      "opencode.json",
      "plugins/gemini/gemini-extension.json",
    ];
    let checked = 0;
    for (const rel of candidates) {
      const full = path.join(repoRoot, rel);
      if (!fs.existsSync(full)) continue;
      checked += 1;
      const raw = fs.readFileSync(full, "utf8");
      assert.doesNotThrow(() => JSON.parse(raw), `${rel} should be valid JSON`);
      assert.doesNotMatch(
        raw,
        /KRISHNA-MANOHAR123\/agent-guard/,
        `${rel} contains stale repo URL`
      );
    }
    assert.ok(checked >= 2, `Expected at least 2 integration manifests, checked ${checked}`);
  });
});
