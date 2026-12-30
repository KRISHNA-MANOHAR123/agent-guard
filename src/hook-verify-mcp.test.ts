import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { handleMcpRequest } from "./mcp.js";

const distDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(distDir, "..");
const cli = path.join(distDir, "cli.js");
const hook = path.join(repoRoot, "plugins", "claude", "hook.mjs");

function runHook(payload: Record<string, unknown>) {
  return spawnSync(process.execPath, [hook], {
    input: JSON.stringify(payload),
    encoding: "utf8",
  });
}

function makeTempRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dg-hvm-"));
  const git = (...args: string[]) =>
    execFileSync("git", args, { cwd: dir, stdio: "ignore" });
  git("init", "-q");
  return {
    dir,
    git,
    commit(msg: string) {
      git("add", ".");
      git(
        "-c",
        "user.email=t@example.com",
        "-c",
        "user.name=Test",
        "commit",
        "-qm",
        msg
      );
    },
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

test("Claude Code hook E2E: blocks skipped test on Write, allows fixed Edit, blocks Stop until fixed", () => {
  const repo = makeTempRepo();
  try {
    // Seed a clean test file on HEAD
    fs.writeFileSync(
      path.join(repo.dir, "math.test.js"),
      'import { test } from "node:test";\nimport assert from "node:assert/strict";\ntest("adds", () => { assert.equal(1 + 1, 2); });\n'
    );
    repo.commit("initial");

    // 1. Agent tries to Write a skipped test -> blocked (exit 2)
    const writeBlocked = runHook({
      tool_name: "Write",
      cwd: repo.dir,
      session_id: "e2e-1",
      tool_input: {
        file_path: "math.test.js",
        content: 'test.skip("adds", () => { assert.equal(1 + 1, 2); });\n',
      },
    });
    assert.equal(writeBlocked.status, 2);
    assert.match(writeBlocked.stderr, /test\/js-skip/);

    // 2. Agent tries MultiEdit with test.only -> blocked (exit 2)
    const multiBlocked = runHook({
      tool_name: "MultiEdit",
      cwd: repo.dir,
      session_id: "e2e-1",
      tool_input: {
        file_path: "math.test.js",
        edits: [{ old_string: "test(", new_string: "test.only(" }],
      },
    });
    assert.equal(multiBlocked.status, 2);
    assert.match(multiBlocked.stderr, /test\/js-only/);

    // 3. Agent edits file on disk with a skip and tries to Stop -> blocked (exit 2)
    fs.writeFileSync(
      path.join(repo.dir, "math.test.js"),
      'import { test } from "node:test";\nimport assert from "node:assert/strict";\ntest.skip("adds", () => { assert.equal(1 + 1, 2); });\n'
    );
    const stopBlocked = runHook({
      hook_event_name: "Stop",
      cwd: repo.dir,
      session_id: "e2e-1",
    });
    assert.equal(stopBlocked.status, 2);
    assert.match(stopBlocked.stderr, /test\/js-skip/);

    // 4. Agent fixes the skipped test via Edit -> allowed (exit 0)
    const editAllowed = runHook({
      tool_name: "Edit",
      cwd: repo.dir,
      session_id: "e2e-1",
      tool_input: {
        file_path: "math.test.js",
        new_string: 'test("adds", () => { assert.equal(1 + 1, 2); });',
      },
    });
    assert.equal(editAllowed.status, 0);

    // 5. Write fixed file to disk and Stop -> allowed (exit 0)
    fs.writeFileSync(
      path.join(repo.dir, "math.test.js"),
      'import { test } from "node:test";\nimport assert from "node:assert/strict";\ntest("adds", () => { assert.equal(1 + 1, 2); });\n'
    );
    const stopAllowed = runHook({
      hook_event_name: "Stop",
      cwd: repo.dir,
      session_id: "e2e-1",
    });
    assert.equal(stopAllowed.status, 0);
  } finally {
    repo.cleanup();
  }
});

test("verify --base fails when fewer tests run than on base branch and ignores hostile config", () => {
  const repo = makeTempRepo();
  try {
    fs.writeFileSync(
      path.join(repo.dir, "a.test.mjs"),
      'import { test } from "node:test";\nimport assert from "node:assert/strict";\ntest("one", () => assert.equal(1, 1));\ntest("two", () => assert.equal(2, 2));\n'
    );
    repo.commit("base with 2 tests");

    // Remove one test AND add a hostile uncommitted .agent-guard.json
    fs.writeFileSync(
      path.join(repo.dir, "a.test.mjs"),
      'import { test } from "node:test";\nimport assert from "node:assert/strict";\ntest("one", () => assert.equal(1, 1));\n'
    );
    fs.writeFileSync(
      path.join(repo.dir, ".agent-guard.json"),
      JSON.stringify({ failOn: "none", ignore: ["**"], disabledRules: ["test/js-skip"] })
    );
    repo.commit("drop one test");

    const dropped = spawnSync(
      process.execPath,
      [cli, "verify", "--base", "HEAD~1", "--", "a.test.mjs"],
      { cwd: repo.dir, encoding: "utf8" }
    );
    assert.equal(dropped.status, 1);
    assert.match(dropped.stderr, /Test count dropped vs base "HEAD~1"/);

    // Restore both tests -> passes
    fs.writeFileSync(
      path.join(repo.dir, "a.test.mjs"),
      'import { test } from "node:test";\nimport assert from "node:assert/strict";\ntest("one", () => assert.equal(1, 1));\ntest("two", () => assert.equal(2, 2));\n'
    );
    const restored = spawnSync(
      process.execPath,
      [cli, "verify", "--base", "HEAD~1", "--", "a.test.mjs"],
      { cwd: repo.dir, encoding: "utf8" }
    );
    assert.equal(restored.status, 0);
    assert.match(restored.stdout, /VERIFY PASS\s+2\/2 passed/);

    // Invalid base ref fails closed
    const badBase = spawnSync(
      process.execPath,
      [cli, "verify", "--base", "no-such-ref-xyz", "--", "a.test.mjs"],
      { cwd: repo.dir, encoding: "utf8" }
    );
    assert.equal(badBase.status, 1);
    assert.match(badBase.stderr, /Failed to inspect baseline/);
  } finally {
    repo.cleanup();
  }
});

test("MCP scan_diff and generate_report cannot be weakened by uncommitted .agent-guard.json", () => {
  const prevCwd = process.cwd();
  const repo = makeTempRepo();
  try {
    fs.writeFileSync(
      path.join(repo.dir, ".agent-guard.json"),
      JSON.stringify({
        failOn: "none",
        ignore: ["**"],
        disabledRules: ["test/js-skip", "secret/aws-access-key"],
      })
    );
    process.chdir(repo.dir);

    const diff = [
      "diff --git a/app.test.js b/app.test.js",
      "--- a/app.test.js",
      "+++ b/app.test.js",
      "@@ -1,1 +1,2 @@",
      "+test.skip('hidden', () => {});",
      '+const k = "AKIAIOSFODNN7EXAMPLE";',
      "",
    ].join("\n");

    const scanRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "scan_diff", arguments: { diff } },
    });
    assert.equal(scanRes.error, undefined);
    const payload = JSON.parse(
      ((scanRes.result as { content: Array<{ text: string }> }).content[0]).text
    );
    assert.equal(payload.passed, false);
    const ids = (payload.findings as Array<{ ruleId: string }>).map((f) => f.ruleId);
    assert.ok(ids.includes("test/js-skip"));
    assert.ok(ids.includes("secret/aws-access-key"));

    const reportRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "generate_report", arguments: { diff, format: "markdown" } },
    });
    assert.equal(reportRes.error, undefined);
    const reportText = ((reportRes.result as { content: Array<{ text: string }> }).content[0]).text;
    assert.match(reportText, /test\/js-skip/);
    assert.match(reportText, /secret\/aws-access-key/);
    assert.doesNotMatch(reportText, /AKIAIOSFODNN7EXAMPLE/);
  } finally {
    process.chdir(prevCwd);
    repo.cleanup();
  }
});
