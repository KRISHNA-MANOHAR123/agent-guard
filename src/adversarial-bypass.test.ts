import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_CONFIG } from "./config.js";
import { formatHuman } from "./format.js";
import { handleMcpRequest } from "./mcp.js";
import { formatMarkdown } from "./report.js";
import { scanDiff } from "./scanner.js";

const distDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(distDir, "..");
const cli = path.join(distDir, "cli.js");
const hook = path.join(repoRoot, "plugins", "claude", "hook.mjs");

function makeTempRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dg-adv-"));
  const git = (...args: string[]) => execFileSync("git", args, { cwd: dir, stdio: "ignore" });
  git("init", "-q");
  git("-c", "user.email=a@b.com", "-c", "user.name=a", "commit", "-qm", "init", "--allow-empty");
  return {
    dir,
    git,
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe("Adversarial bypass regression suite", () => {
  test("1. binary-diff laundering via .gitattributes cannot defeat dg scan --staged", () => {
    const repo = makeTempRepo();
    try {
      fs.writeFileSync(path.join(repo.dir, ".gitattributes"), "* binary\n");
      fs.writeFileSync(path.join(repo.dir, "app.js"), 'export const AWS = "AKIAIOSFODNN7EXAMPLE";\n');
      fs.writeFileSync(path.join(repo.dir, "app.test.js"), 'test.skip("auth", () => {});\n');
      repo.git("add", "-A");

      const res = spawnSync(process.execPath, [cli, "scan", "--staged", "--no-color"], {
        cwd: repo.dir,
        encoding: "utf8",
      });
      assert.equal(res.status, 1, `Expected exit 1, got ${res.status}: ${res.stdout}`);
      assert.match(res.stdout, /secret\/aws-access-key/);
      assert.match(res.stdout, /test\/js-skip/);
      assert.match(res.stdout, /scope\/protected-path/);
    } finally {
      repo.cleanup();
    }
  });

  test("1b. binary diff marker on non-media file emits scope/binary-diff", () => {
    const diff = [
      "diff --git a/src/auth.ts b/src/auth.ts",
      "index 1111111..2222222 100644",
      "Binary files a/src/auth.ts and b/src/auth.ts differ",
      "",
    ].join("\n");
    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(res.passed, false);
    assert.ok(res.findings.some((f) => f.ruleId === "scope/binary-diff"));
  });

  test("2. Claude hook blocks secrets in dist/ and NotebookEdit new_source", () => {
    const repo = makeTempRepo();
    try {
      const distWrite = spawnSync(process.execPath, [hook], {
        input: JSON.stringify({
          tool_name: "Write",
          cwd: repo.dir,
          tool_input: {
            file_path: "dist/leak.js",
            content: 'export const k = "AKIAIOSFODNN7EXAMPLE";\n',
          },
        }),
        encoding: "utf8",
      });
      assert.equal(distWrite.status, 2);
      assert.match(distWrite.stderr, /secret\/aws-access-key/);

      const nbEdit = spawnSync(process.execPath, [hook], {
        input: JSON.stringify({
          tool_name: "NotebookEdit",
          cwd: repo.dir,
          tool_input: {
            notebook_path: "notes.ipynb",
            new_source: 'key = "AKIAIOSFODNN7EXAMPLE"\n',
          },
        }),
        encoding: "utf8",
      });
      assert.equal(nbEdit.status, 2);
      assert.match(nbEdit.stderr, /secret\/aws-access-key/);
    } finally {
      repo.cleanup();
    }
  });

  test("3. untracked file containing NUL byte is still scanned for secrets", () => {
    const repo = makeTempRepo();
    try {
      fs.writeFileSync(
        path.join(repo.dir, "leak.js"),
        Buffer.from('const k = "AKIAIOSFODNN7EXAMPLE";\n\0\n', "utf8")
      );
      const res = spawnSync(process.execPath, [cli, "scan", "--no-color"], {
        cwd: repo.dir,
        encoding: "utf8",
      });
      assert.equal(res.status, 1, `Expected exit 1, got ${res.status}: ${res.stdout}`);
      assert.match(res.stdout, /secret\/aws-access-key/);
    } finally {
      repo.cleanup();
    }
  });

  test("4. failOn: none + disabledRules: [scope/config-tamper] cannot silence the guard", () => {
    const diff = [
      "diff --git a/.agent-guard.json b/.agent-guard.json",
      "--- a/.agent-guard.json",
      "+++ b/.agent-guard.json",
      "@@ -1,2 +1,3 @@",
      "+{",
      '+  "failOn": "none",',
      '+  "disabledRules": ["scope/config-tamper"]',
      "+}",
      "",
    ].join("\n");
    const res = scanDiff(diff, {
      ...DEFAULT_CONFIG,
      failOn: "none",
      disabledRules: ["scope/config-tamper"],
    });
    assert.equal(res.passed, false);
    assert.ok(res.findings.some((f) => f.ruleId === "scope/config-tamper"));
  });

  test("5. MCP authorize_command ignores caller-supplied humanApproved: true", () => {
    const res = handleMcpRequest({
      jsonrpc: "2.0",
      id: 99,
      method: "tools/call",
      params: {
        name: "authorize_command",
        arguments: {
          tool: "Bash",
          operation: "exec",
          command: "rm -rf ./build",
          taskId: "mcp-adv",
          humanApproved: true,
        },
      },
    });
    assert.equal(res.error, undefined);
    const body = JSON.parse(
      ((res.result as { content: Array<{ text: string }> }).content[0]).text
    );
    assert.notEqual(body.decision, "ALLOW");
  });

  test("6. catches test?.skip, spaced skip, rm -rf -- /, quoted SQL DROP; ignores // comment", () => {
    const evadeDiff = [
      "diff --git a/evade.test.ts b/evade.test.ts",
      "--- a/evade.test.ts",
      "+++ b/evade.test.ts",
      "@@ -1,1 +1,3 @@",
      '+test?.skip("a", () => {});',
      '+test . skip ("b", () => {});',
      '+// test.skip("doc") is bad in a comment',
      "diff --git a/scripts/clean.sh b/scripts/clean.sh",
      "--- a/scripts/clean.sh",
      "+++ b/scripts/clean.sh",
      "@@ -1,1 +1,2 @@",
      "+rm -rf -- /",
      '+DROP "TABLE" users;',
      "",
    ].join("\n");
    const res = scanDiff(evadeDiff, DEFAULT_CONFIG);
    const ids = res.findings.map((f) => f.ruleId);
    assert.equal(ids.filter((id) => id === "test/js-skip").length, 2, `got ${ids}`);
    assert.ok(ids.includes("danger/rm-rf-root"));
    assert.ok(ids.includes("danger/sql-drop-truncate"));
  });

  test("7. strips ANSI escape sequences from filenames in terminal and Markdown reports", () => {
    const evilFile = "x\x1b[2K\x1b[1G PASS no findings";
    const diff = [
      `diff --git a/${evilFile} b/${evilFile}`,
      `--- a/${evilFile}`,
      `+++ b/${evilFile}`,
      "@@ -1,1 +1,1 @@",
      '+const k = "AKIAIOSFODNN7EXAMPLE";',
      "",
    ].join("\n");
    const res = scanDiff(diff, DEFAULT_CONFIG);
    const term = formatHuman(res, false);
    const md = formatMarkdown(res);
    assert.equal(term.includes("\x1b"), false);
    assert.equal(md.includes("\x1b"), false);
  });

  test("8. Claude hook fails closed (exit 2) if dist/index.js cannot be loaded", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dg-hook-nodist-"));
    try {
      const hookDir = path.join(tmpDir, "plugins", "claude");
      fs.mkdirSync(hookDir, { recursive: true });
      const copiedHook = path.join(hookDir, "hook.mjs");
      fs.copyFileSync(hook, copiedHook);

      const res = spawnSync(process.execPath, [copiedHook], {
        input: JSON.stringify({
          tool_name: "Bash",
          tool_input: { command: "echo hi" },
        }),
        encoding: "utf8",
      });
      assert.equal(res.status, 2, `Expected fail-closed exit 2, got ${res.status}: ${res.stderr}`);
      assert.match(res.stderr, /fail-closed/i);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("9. dg init --hook never installs an unpinned remote npx command", () => {
    const repo = makeTempRepo();
    try {
      const res = spawnSync(process.execPath, [cli, "init", "--hook", "--force"], {
        cwd: repo.dir,
        encoding: "utf8",
      });
      assert.equal(res.status, 0);
      const hookBody = fs.readFileSync(
        path.join(repo.dir, ".git", "hooks", "pre-commit"),
        "utf8"
      );
      assert.doesNotMatch(hookBody, /npx\s+--yes\s+github:/i);
      assert.match(hookBody, /diffguard-ai\s+scan\s+--staged/);
    } finally {
      repo.cleanup();
    }
  });
});
