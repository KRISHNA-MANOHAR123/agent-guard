import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_CONFIG } from "./config.js";
import { authorizeOperation } from "./auth.js";
import { formatHuman } from "./format.js";
import { handleMcpRequest } from "./mcp.js";
import { formatHtml, formatMarkdown, formatSarif } from "./report.js";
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

  test("10. detects neutered package.json test script and rejects option-like --range/--base", () => {
    const pkgDiff = [
      "diff --git a/package.json b/package.json",
      "--- a/package.json",
      "+++ b/package.json",
      "@@ -1,3 +1,3 @@",
      '-    "test": "node --test",',
      '+    "test": "echo skipped && exit 0",',
      "",
    ].join("\n");
    const pkgRes = scanDiff(pkgDiff, DEFAULT_CONFIG);
    assert.equal(pkgRes.passed, false);
    assert.ok(pkgRes.findings.some((f) => f.ruleId === "test/ci-step-removed"));

    const repo = makeTempRepo();
    try {
      const badRange = spawnSync(
        process.execPath,
        [cli, "scan", "--range", "--output=/tmp/pwned.txt"],
        { cwd: repo.dir, encoding: "utf8" }
      );
      assert.equal(badRange.status, 2);
      assert.match(badRange.stderr, /Invalid --range/);

      const badBase = spawnSync(
        process.execPath,
        [cli, "scan", "--base", "--output=/tmp/pwned.txt"],
        { cwd: repo.dir, encoding: "utf8" }
      );
      assert.equal(badBase.status, 2);
      assert.match(badBase.stderr, /Invalid --base/);
    } finally {
      repo.cleanup();
    }
  });

  test("11. Claude hook allows routine ls/npm test but still blocks rm -rf / and core.hooksPath bypass", () => {
    const ls = spawnSync(process.execPath, [hook], {
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command: "ls -la" } }),
      encoding: "utf8",
    });
    assert.equal(ls.status, 0, `Expected ls allowed, got ${ls.status}: ${ls.stderr}`);

    const npmTest = spawnSync(process.execPath, [hook], {
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command: "npm test" } }),
      encoding: "utf8",
    });
    assert.equal(npmTest.status, 0);

    const rmRoot = spawnSync(process.execPath, [hook], {
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command: "rm -rf /" } }),
      encoding: "utf8",
    });
    assert.equal(rmRoot.status, 2);

    const hookBypass = spawnSync(process.execPath, [hook], {
      input: JSON.stringify({
        tool_name: "Bash",
        tool_input: { command: "git -c core.hooksPath=/dev/null commit -m x" },
      }),
      encoding: "utf8",
    });
    assert.equal(hookBypass.status, 2);
  });

  test("12. force-with-lease allowed, hook-bypass/lang gaps caught, nested .env protected, SARIF URI encoded", () => {
    const diff = [
      "diff --git a/scripts/push.sh b/scripts/push.sh",
      "--- a/scripts/push.sh",
      "+++ b/scripts/push.sh",
      "@@ -1,1 +1,3 @@",
      "+git push --force-with-lease origin main",
      "+HUSKY=0 git commit -m bypass",
      "+// @ts-expect-error temp",
      "diff --git a/packages/api/.env b/packages/api/.env",
      "--- a/packages/api/.env",
      "+++ b/packages/api/.env",
      "@@ -1,1 +1,1 @@",
      "+FOO=bar",
      "diff --git a/my file.js b/my file.js",
      "--- a/my file.js",
      "+++ b/my file.js",
      "@@ -1,1 +1,1 @@",
      '+const k = "AKIAIOSFODNN7EXAMPLE";',
      "",
    ].join("\n");
    const res = scanDiff(diff, DEFAULT_CONFIG);
    const ids = res.findings.map((f) => f.ruleId);
    assert.equal(ids.includes("danger/force-push"), false, "force-with-lease should not trigger force-push");
    assert.ok(ids.includes("danger/no-verify"));
    assert.ok(ids.includes("test/checker-silenced"));
    assert.ok(
      res.findings.some((f) => f.ruleId === "scope/protected-path" && f.file === "packages/api/.env")
    );

    const sarif = JSON.parse(formatSarif(res));
    const uris = sarif.runs[0].results.map(
      (r: { locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }> }) =>
        r.locations[0].physicalLocation.artifactLocation.uri
    );
    assert.ok(uris.includes("my%20file.js"), `Expected encoded URI my%20file.js, got ${uris}`);
  });

  test("13. dg init --hook never falls back to repo-controlled ./dist/cli.js", () => {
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
      assert.doesNotMatch(hookBody, /\.\/dist\/cli\.js/);
    } finally {
      repo.cleanup();
    }
  });

  test("14. mnemonic diff prefixes (i/, w/, c/, o/) still trigger config-tamper and protected-path", () => {
    const diff = [
      "diff --git i/.agent-guard.json w/.agent-guard.json",
      "--- i/.agent-guard.json",
      "+++ w/.agent-guard.json",
      "@@ -1,1 +1,1 @@",
      '+{ "failOn": "none" }',
      "",
    ].join("\n");
    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(res.passed, false);
    const ids = res.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("scope/config-tamper"), `Expected scope/config-tamper in ${ids}`);
    assert.ok(ids.includes("scope/protected-path"), `Expected scope/protected-path in ${ids}`);
  });

  test("15. hard DENY blocks wrapped and variant rm -rf root/home even with humanApproved", () => {
    const variants = [
      "rm -rf ${HOME}",
      'rm -rf "$HOME"/',
      "rm -rf ~/",
      "rm -rf //",
      "sudo rm -rf /",
      "env rm -rf /",
      "command rm -rf /",
    ];
    for (const cmd of variants) {
      const res = authorizeOperation({
        tool: "Bash",
        operation: "exec",
        command: cmd,
        taskId: "rm-adv",
        humanApproved: true,
      });
      assert.equal(res.decision, "DENY", `Expected DENY for "${cmd}", got ${res.decision}`);
    }
  });

  test("16. Claude hook blocks dangling symlinks pointing outside repository boundary", () => {
    const repo = makeTempRepo();
    const linkPath = path.join(repo.dir, "escape-link.txt");
    const outsideTarget = path.join(os.tmpdir(), `dg-nonexistent-${Date.now()}.txt`);
    try {
      try {
        fs.symlinkSync(outsideTarget, linkPath, "file");
      } catch {
        // Windows without symlink privilege — skip cleanly
        return;
      }
      const res = spawnSync(process.execPath, [hook], {
        input: JSON.stringify({
          tool_name: "Write",
          cwd: repo.dir,
          tool_input: { file_path: "escape-link.txt", content: "hi\n" },
        }),
        encoding: "utf8",
      });
      assert.equal(res.status, 2, `Expected dangling symlink blocked (2), got ${res.status}`);
      assert.match(res.stderr, /outside repository boundary/i);
    } finally {
      repo.cleanup();
    }
  });

  test("17. escapeMarkdownCell escapes backticks, backslashes, and brackets", () => {
    const evilFile = "a`b[img](https://evil.test)\\c.js";
    const diff = [
      `diff --git a/${evilFile} b/${evilFile}`,
      `--- a/${evilFile}`,
      `+++ b/${evilFile}`,
      "@@ -1,1 +1,1 @@",
      '+const k = "AKIAIOSFODNN7EXAMPLE";',
      "",
    ].join("\n");
    const res = scanDiff(diff, DEFAULT_CONFIG);
    const md = formatMarkdown(res);
    assert.ok(md.includes("\\`"), `Expected escaped backtick in Markdown: ${md}`);
    assert.ok(md.includes("\\["), `Expected escaped bracket in Markdown: ${md}`);
  });

  test("18. formatHtml strips control chars, formatHuman warns on 0 lines, POLICY_IDS covers binary-diff & allowlist, pages.yml SHA-pinned", () => {
    const pagesYml = fs.readFileSync(
      path.join(repoRoot, ".github", "workflows", "pages.yml"),
      "utf8"
    );
    const usesLines = pagesYml.match(/^\s*(?:-\s*)?(?:id:\s*\w+\s*\n\s*)?uses:\s*(\S+)/gm) ?? [];
    assert.ok(usesLines.length >= 4, `Expected >=4 action uses in pages.yml, got ${usesLines.length}`);
    for (const line of usesLines) {
      assert.match(line, /@[0-9a-f]{40}/, `Expected SHA-pinned action in pages.yml: ${line}`);
    }

    const binDiff = [
      "diff --git a/payload.bin b/payload.bin",
      "Binary files /dev/null and b/payload.bin differ",
      "",
    ].join("\n");
    const binRes = scanDiff(binDiff, {
      ...DEFAULT_CONFIG,
      disabledRules: ["scope/binary-diff", "scope/outside-allowlist"],
      allow: ["src/**"],
    });
    const binIds = binRes.findings.map((f) => f.ruleId);
    assert.ok(binIds.includes("scope/binary-diff"), `scope/binary-diff should not be disableable: ${binIds}`);
    assert.ok(binIds.includes("scope/outside-allowlist"), `scope/outside-allowlist should not be disableable: ${binIds}`);

    const emptyPass = formatHuman(
      {
        passed: true,
        failOn: "high",
        summary: {
          filesScanned: 2,
          addedLines: 0,
          deletedLines: 0,
          totalFindings: 0,
          suppressedFindings: 0,
          bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
          byCategory: {
            secret: 0,
            "test-integrity": 0,
            dangerous: 0,
            debug: 0,
            "error-handling": 0,
            scope: 0,
          },
        },
        findings: [],
        suppressions: [],
      },
      false
    );
    assert.match(emptyPass, /0 lines scanned/i);

    const html = formatHtml(
      scanDiff(
        [
          "diff --git a/x\x1b[2K.js b/x\x1b[2K.js",
          "--- a/x\x1b[2K.js",
          "+++ b/x\x1b[2K.js",
          "@@ -1,1 +1,1 @@",
          '+const k = "AKIAIOSFODNN7EXAMPLE";',
          "",
        ].join("\n"),
        DEFAULT_CONFIG
      )
    );
    assert.ok(!html.includes("\x1b"), "HTML report must strip ESC control bytes");
  });

  test("19. CLI loads and applies .agent-guard-policy.json (PolicyV1) via policyToConfig", () => {
    const repo = makeTempRepo();
    try {
      fs.writeFileSync(
        path.join(repo.dir, ".agent-guard-policy.json"),
        JSON.stringify({
          version: 1,
          profile: "strict",
          policies: { allowedPaths: ["allowed/**"] },
        }),
        "utf8"
      );
      fs.writeFileSync(path.join(repo.dir, "outside.js"), "export const ok = 1;\n", "utf8");
      const res = spawnSync(process.execPath, [cli, "scan"], {
        cwd: repo.dir,
        encoding: "utf8",
      });
      assert.equal(res.status, 1, `Expected exit 1 from PolicyV1 allowedPaths, got ${res.status}: ${res.stdout}`);
      assert.match(res.stdout, /scope\/outside-allowlist/);
    } finally {
      repo.cleanup();
    }
  });

  test("20. shipped agent configs drop dead Gemini keys and avoid repo-local ./dist/cli.js", () => {
    const geminiCfg = JSON.parse(
      fs.readFileSync(path.join(repoRoot, ".gemini", "config.json"), "utf8")
    ) as Record<string, unknown>;
    assert.equal("defaultFailOn" in geminiCfg, false, "Remove unused defaultFailOn from .gemini/config.json");
    assert.equal("jsonOutput" in geminiCfg, false, "Remove unused jsonOutput from .gemini/config.json");

    for (const rel of ["opencode.json", ".cursor/mcp.json"]) {
      const text = fs.readFileSync(path.join(repoRoot, rel), "utf8");
      assert.doesNotMatch(text, /\.\/dist\/cli\.js/, `${rel} must not invoke gitignored ./dist/cli.js`);
      assert.match(text, /"diffguard-ai"/, `${rel} should invoke the diffguard-ai binary`);
    }
  });
});
