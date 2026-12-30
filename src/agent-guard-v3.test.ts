import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { DEFAULT_CONFIG } from "./config.js";
import { formatSarif } from "./report.js";
import { scanDiff } from "./scanner.js";
import { EXIT_CODES } from "./types.js";

function makeDiff(filePath: string, addedLines: string[], deletedLines: string[] = []): string {
  const header = `diff --git a/${filePath} b/${filePath}\n--- a/${filePath}\n+++ b/${filePath}\n@@ -1,${Math.max(1, deletedLines.length)} +1,${Math.max(1, addedLines.length)} @@\n`;
  const dels = deletedLines.map((l) => `-${l}`).join("\n");
  const adds = addedLines.map((l) => `+${l}`).join("\n");
  return header + (dels ? dels + "\n" : "") + (adds ? adds + "\n" : "");
}

describe("Agent Guard 3.0 — Phase 1 bypass regression tests", () => {
  it("reports a test file renamed to a non-test path", () => {
    const diff =
      "diff --git a/src/auth.test.ts b/src/auth.txt\n" +
      "similarity index 100%\n" +
      "rename from src/auth.test.ts\n" +
      "rename to src/auth.txt\n";
    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(res.passed, false);
    assert.ok(
      res.findings.some((f) => f.ruleId === "test/renamed-away"),
      "must report test/renamed-away"
    );
  });

  it("reports a test file renamed into an ignored path (e.g. dist/)", () => {
    const diff =
      "diff --git a/src/auth.test.ts b/dist/auth.test.ts\n" +
      "similarity index 100%\n" +
      "rename from src/auth.test.ts\n" +
      "rename to dist/auth.test.ts\n";
    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(res.passed, false);
    assert.ok(
      res.findings.some((f) => f.ruleId === "test/renamed-away"),
      "must report test file renamed into ignored path"
    );
  });

  it("flags tampering with ignore, protectedPaths, allow, maxFiles, maxLines in .agent-guard.json", () => {
    const diff = makeDiff(".agent-guard.json", [
      '  "ignore": ["**"],',
      '  "protectedPaths": [],',
    ]);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(res.passed, false);
    assert.ok(
      res.findings.some((f) => f.ruleId === "scope/config-tamper"),
      "must flag ignore/protectedPaths tampering as scope/config-tamper"
    );
  });

  it("refuses to let inline ignore comments silence critical secrets or dangerous commands", () => {
    const fakeKey = "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";
    const diff = makeDiff("src/secret.ts", [
      `const k = "${fakeKey}"; // agent-guard-ignore: secret/openai-key reason: testing bypass`,
      `rm -fr / # agent-guard-ignore: danger/rm-rf-root reason: testing bypass`,
    ]);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(res.passed, false);
    assert.ok(res.findings.some((f) => f.ruleId === "secret/openai-key"));
    assert.ok(res.findings.some((f) => f.ruleId === "danger/rm-rf-root"));
    assert.equal(res.suppressions?.length ?? 0, 0);
  });

  it("includes active waivers in SARIF output", () => {
    const diff = makeDiff("src/app.ts", [
      "console.log('banner'); // agent-guard-ignore: debug/console-log reason: CLI startup banner",
    ]);
    const res = scanDiff(diff, { ...DEFAULT_CONFIG, failOn: "low" });
    assert.equal(res.passed, true);
    const sarif = JSON.parse(formatSarif(res));
    const waivers = sarif.runs?.[0]?.properties?.suppressions;
    assert.ok(Array.isArray(waivers) && waivers.length === 1);
    assert.equal(waivers[0].reason, "CLI startup banner");
  });

  it("detects relaxed TypeScript and lowered numeric coverage thresholds", () => {
    const diff =
      makeDiff("tsconfig.json", ['  "strictNullChecks": false,', '  "noImplicitAny": false,']) +
      makeDiff("jest.config.js", ["    lines: 40,"], ["    lines: 80,"]);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    const weakened = res.findings.filter((f) => f.ruleId === "test/config-weakened");
    assert.ok(weakened.length >= 2, `expected >= 2 config-weakened findings, got ${weakened.length}`);
  });

  it("in --base mode, never loads PR working-tree .agent-guard.json when base has none", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ag-base-tamper-"));
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: tmp, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: tmp, stdio: "ignore" });
      execFileSync("git", ["config", "user.name", "Test"], { cwd: tmp, stdio: "ignore" });
      fs.writeFileSync(path.join(tmp, "app.ts"), "export const ok = 1;\n", "utf8");
      execFileSync("git", ["add", "."], { cwd: tmp, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "base"], { cwd: tmp, stdio: "ignore" });

      // PR adds a weakening .agent-guard.json AND a secret
      fs.writeFileSync(
        path.join(tmp, ".agent-guard.json"),
        JSON.stringify({ failOn: "none", ignore: ["**"] }, null, 2),
        "utf8"
      );
      const fakeAws = "AK" + "IA" + "IOSFODNN7EXAMPLE";
      fs.writeFileSync(path.join(tmp, "leak.ts"), `export const k = "${fakeAws}";\n`, "utf8");
      execFileSync("git", ["add", "."], { cwd: tmp, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "pr-tamper"], { cwd: tmp, stdio: "ignore" });

      const cliPath = path.resolve(process.cwd(), "dist", "cli.js");
      let code = 0;
      let stdout = "";
      try {
        stdout = execFileSync(process.execPath, [cliPath, "scan", "--base", "HEAD~1", "--json"], {
          cwd: tmp,
          encoding: "utf8",
          stdio: ["pipe", "pipe", "pipe"],
        });
      } catch (err: unknown) {
        const e = err as { status: number; stdout: string };
        code = e.status;
        stdout = e.stdout;
      }

      assert.equal(code, EXIT_CODES.FINDINGS);
      const parsed = JSON.parse(stdout);
      assert.equal(parsed.passed, false);
      assert.ok(parsed.findings.some((f: { ruleId: string }) => f.ruleId === "secret/aws-access-key"));
      assert.ok(parsed.findings.some((f: { ruleId: string }) => f.ruleId === "scope/config-tamper"));
      assert.equal(stdout.includes(fakeAws), false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
