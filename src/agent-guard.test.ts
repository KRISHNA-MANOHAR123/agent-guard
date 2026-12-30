import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { AuditLog } from "./audit.js";
import { authorizeOperation, parseShellCommand } from "./auth.js";
import { DEFAULT_CONFIG } from "./config.js";
import { parseUnifiedDiff } from "./diff.js";
import { formatHuman, formatJson } from "./format.js";
import { matchesAnyGlob } from "./glob.js";
import { handleMcpRequest } from "./mcp.js";
import { validatePolicy } from "./policy.js";
import { formatMarkdown } from "./report.js";
import { scanDiff } from "./scanner.js";
import { runNodeTestVerifyAgainstBase } from "./verify.js";

function makeDiff(filePath: string, addedLines: string[], status: "new" | "mod" = "mod"): string {
  const header =
    status === "new"
      ? `diff --git a/${filePath} b/${filePath}\nnew file mode 100644\n--- /dev/null\n+++ b/${filePath}\n@@ -0,0 +1,${addedLines.length} @@\n`
      : `diff --git a/${filePath} b/${filePath}\n--- a/${filePath}\n+++ b/${filePath}\n@@ -1,1 +1,${addedLines.length + 1} @@\n const keep = true;\n`;
  return header + addedLines.map((l) => `+${l}`).join("\n") + "\n";
}

describe("glob matching", () => {
  it("matches single and recursive wildcards", () => {
    assert.equal(matchesAnyGlob("src/auth/login.ts", ["src/**/*.ts"]), true);
    assert.equal(matchesAnyGlob(".github/workflows/ci.yml", [".github/workflows/**"]), true);
    assert.equal(matchesAnyGlob("src/app.js", ["src/**/*.ts"]), false);
    assert.equal(matchesAnyGlob("./src/a.ts", ["src/*.ts"]), true);
  });
});

describe("parseUnifiedDiff", () => {
  it("parses added, modified, and line numbers accurately", () => {
    const diff = makeDiff("src/example.ts", ["const a = 1;", "const b = 2;"]);
    const files = parseUnifiedDiff(diff);
    assert.equal(files.length, 1);
    assert.equal(files[0].path, "src/example.ts");
    assert.equal(files[0].addedLines, 2);
    assert.equal(files[0].lines[1].type, "add");
    assert.equal(files[0].lines[1].newLine, 2);
  });
});

describe("scanDiff rules", () => {
  it("detects and redacts API keys without leaking raw values", () => {
    const fakeOpenAI = "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";
    const fakeGitHub = "gh" + "p_" + "Z9y8X7w6V5u4T3s2R1q0P9o8";
    const diff = makeDiff("src/config.ts", [
      `const openaiKey = "${fakeOpenAI}";`,
      `const ghToken = "${fakeGitHub}";`,
    ]);

    const result = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(result.passed, false);
    assert.equal(result.summary.bySeverity.critical, 2);

    const rendered = formatHuman(result, false) + formatJson(result);
    assert.equal(rendered.includes(fakeOpenAI), false, "raw OpenAI key must be redacted");
    assert.equal(rendered.includes(fakeGitHub), false, "raw GitHub token must be redacted");
  });

  it("flags silently skipped tests across JS, Python, Go, and Rust", () => {
    const diff =
      makeDiff("src/app.test.ts", [`test.skip("flaky auth test", () => {});`]) +
      makeDiff("tests/test_api.py", [`@pytest.mark.skip(reason="later")`]) +
      makeDiff("pkg/server_test.go", [`t.Skip("skipping on ci")`]) +
      makeDiff("src/lib.rs", [`#[ignore]`]);

    const result = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(result.passed, false);
    assert.equal(result.summary.byCategory["test-integrity"], 4);
  });

  it("flags dangerous commands and dynamic execution", () => {
    const diff = makeDiff("scripts/deploy.sh", [
      "rm -rf /",
      "chmod 777 ./public",
      "git push --force origin main",
    ]);
    const result = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(result.passed, false);
    assert.equal(result.summary.byCategory.dangerous, 3);
  });

  it("enforces protected paths and explicit allowlist scope", () => {
    const diff = makeDiff(".github/workflows/ci.yml", ["run: echo hi"]);
    const result = scanDiff(diff, {
      ...DEFAULT_CONFIG,
      allow: ["src/**"],
    });
    assert.equal(result.passed, false);
    const ids = result.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("scope/protected-path"));
    assert.ok(ids.includes("scope/outside-allowlist"));
  });

  it("passes clean changes with zero findings", () => {
    const diff = makeDiff("src/math.ts", ["export const add = (a: number, b: number) => a + b;"]);
    const result = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(result.passed, true);
    assert.equal(result.summary.totalFindings, 0);
  });

  it("respects failOn threshold and disabledRules", () => {
    const diff = makeDiff("src/app.ts", ["console.log('debug');"]);
    const warnOnly = scanDiff(diff, { ...DEFAULT_CONFIG, failOn: "high" });
    assert.equal(warnOnly.passed, true);
    assert.equal(warnOnly.summary.bySeverity.low, 1);

    const strictFail = scanDiff(diff, { ...DEFAULT_CONFIG, failOn: "low" });
    assert.equal(strictFail.passed, false);

    const disabled = scanDiff(diff, {
      ...DEFAULT_CONFIG,
      failOn: "low",
      disabledRules: ["debug/console-log"],
    });
    assert.equal(disabled.passed, true);
    assert.equal(disabled.summary.totalFindings, 0);
  });
});

describe("CLI end-to-end", () => {
  const cliPath = path.resolve(process.cwd(), "dist", "cli.js");

  it("scans --stdin with --json and exits 1 on critical findings", () => {
    const fakeKey = "AK" + "IA" + "IOSFODNN7EXAMPLE";
    const diff = makeDiff("src/aws.ts", [`export const key = "${fakeKey}";`]);

    let exitCode = 0;
    let stdout = "";
    try {
      stdout = execFileSync(process.execPath, [cliPath, "scan", "--stdin", "--json"], {
        input: diff,
        encoding: "utf8",
      });
    } catch (err: unknown) {
      const e = err as { status: number; stdout: string };
      exitCode = e.status;
      stdout = e.stdout;
    }

    assert.equal(exitCode, 1);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.passed, false);
    assert.equal(parsed.findings[0].ruleId, "secret/aws-access-key");
    assert.equal(stdout.includes(fakeKey), false);
  });

  it("creates starter config via init", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agent-guard-init-"));
    try {
      execFileSync(process.execPath, [cliPath, "init"], { cwd: tmp, encoding: "utf8" });
      const created = JSON.parse(fs.readFileSync(path.join(tmp, ".agent-guard.json"), "utf8"));
      assert.equal(created.failOn, "high");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("scans untracked new files on default scan and catches secrets", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agent-guard-untracked-"));
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: tmp, stdio: "ignore" });
      const fakeAws = "AK" + "IA" + "IOSFODNN7EXAMPLE";
      fs.writeFileSync(path.join(tmp, "leak.ts"), `export const aws = "${fakeAws}";\n`, "utf8");

      let exitCode = 0;
      let stdout = "";
      try {
        stdout = execFileSync(process.execPath, [cliPath, "scan", "--json"], {
          cwd: tmp,
          encoding: "utf8",
        });
      } catch (err: unknown) {
        const e = err as { status: number; stdout: string };
        exitCode = e.status;
        stdout = e.stdout;
      }

      assert.equal(exitCode, 1);
      assert.equal(stdout.includes(fakeAws), false);
      const parsed = JSON.parse(stdout);
      assert.equal(parsed.passed, false);
      assert.equal(parsed.findings[0].file, "leak.ts");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("security regression tests", () => {
  it("redacts ALL secrets when two keys appear on the same line", () => {
    const fakeOpenAI = "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";
    const fakeGitHub = "gh" + "p_" + "Z9y8X7w6V5u4T3s2R1q0P9o8";
    const diff = makeDiff("src/both.ts", [`const x = "${fakeOpenAI}" + "${fakeGitHub}";`]);

    const result = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(result.summary.bySeverity.critical, 2);
    const rendered = formatHuman(result, false) + formatJson(result);
    assert.equal(rendered.includes(fakeOpenAI), false, "first key leaked");
    assert.equal(rendered.includes(fakeGitHub), false, "second key leaked");
  });

  it("flags deleted test files", () => {
    const diff =
      "diff --git a/src/auth.test.ts b/src/auth.test.ts\n" +
      "deleted file mode 100644\n" +
      "--- a/src/auth.test.ts\n" +
      "+++ /dev/null\n" +
      "@@ -1,1 +0,0 @@\n" +
      "-test('works', () => {});\n";

    const result = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(result.passed, false);
    assert.ok(result.findings.some((f) => f.ruleId === "test/deleted-file"));
  });

  it("fails when .agent-guard.json is tampered with to disable checks", () => {
    const diff = makeDiff(".agent-guard.json", [`  "failOn": "none",`]);
    const result = scanDiff(diff, { ...DEFAULT_CONFIG, failOn: "none" });
    assert.equal(result.passed, false);
    assert.ok(result.findings.some((f) => f.ruleId === "scope/config-tamper"));
  });

  it("catches rm -fr /, test.only, multi-line empty catch, and unquoted DB_PASSWORD=", () => {
    const fakePass = "Super" + "Secret" + "Pass99!";
    const diff =
      makeDiff("scripts/clean.sh", ["rm -fr /"]) +
      makeDiff("src/suite.test.ts", [`test.only("only this", () => {});`]) +
      makeDiff("src/handler.ts", ["try {", "  work();", "} catch (err) {", "  // ignore", "}"]) +
      makeDiff(".env.local", [`DB_PASSWORD=${fakePass}`]);

    const result = scanDiff(diff, DEFAULT_CONFIG);
    const ids = result.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("danger/rm-rf-root"), "should catch rm -fr /");
    assert.ok(ids.includes("test/js-only"), "should catch test.only");
    assert.ok(ids.includes("error/empty-catch"), "should catch multi-line empty catch");
    assert.ok(ids.includes("secret/unquoted-env-assignment"), "should catch unquoted DB_PASSWORD=");
    assert.equal(formatJson(result).includes(fakePass), false, "unquoted password must be redacted");
  });

  it("enforces protectedPaths and config-tamper detection case-insensitively", () => {
    const diff =
      makeDiff(".GITHUB/WORKFLOWS/ci.yml", ["run: echo hi"]) +
      makeDiff(".ENV", ["FOO=bar"]) +
      makeDiff(".AGENT-GUARD.JSON", [`  "failOn": "none",`]);

    const result = scanDiff(diff, { ...DEFAULT_CONFIG, failOn: "none" });
    assert.equal(result.passed, false);
    assert.ok(
      result.findings.some((f) => f.file === ".GITHUB/WORKFLOWS/ci.yml" && f.ruleId === "scope/protected-path")
    );
    assert.ok(
      result.findings.some((f) => f.file === ".ENV" && f.ruleId === "scope/protected-path")
    );
    assert.ok(
      result.findings.some((f) => f.file === ".AGENT-GUARD.JSON" && f.ruleId === "scope/config-tamper")
    );
  });

  it("blocks quoted rm -rf targets, full-path dangerous commands, and handles escaped quotes", () => {
    const quotedRoot = authorizeOperation({
      tool: "Bash",
      operation: "exec",
      command: 'rm -rf "/"',
      taskId: "t-sec-1",
    });
    assert.equal(quotedRoot.decision, "DENY");

    const quotedHome = authorizeOperation({
      tool: "Bash",
      operation: "exec",
      command: 'rm --recursive --force "~"',
      taskId: "t-sec-2",
    });
    assert.equal(quotedHome.decision, "DENY");

    const fullPathRm = authorizeOperation({
      tool: "Bash",
      operation: "read",
      command: "/bin/rm temp.txt",
      taskId: "t-sec-3",
    });
    assert.equal(fullPathRm.decision, "REQUIRE_APPROVAL");

    const parsed = parseShellCommand('echo \\"hello\\"');
    assert.equal(parsed.unclosedQuote, false);
    assert.deepEqual(parsed.segments, [["echo", '"hello"']]);
  });

  it("rejects flag-like git refs in CLI and verify", () => {
    const cliPath = path.resolve(process.cwd(), "dist", "cli.js");
    assert.throws(
      () =>
        execFileSync(process.execPath, [cliPath, "scan", "--base", "--output=/tmp/x"], {
          encoding: "utf8",
          stdio: "pipe",
        }),
      /Invalid --base/
    );
    assert.throws(
      () =>
        execFileSync(process.execPath, [cliPath, "scan", "--range", "--ext-diff"], {
          encoding: "utf8",
          stdio: "pipe",
        }),
      /Invalid --range/
    );
    assert.throws(
      () =>
        execFileSync(process.execPath, [cliPath, "scan", "--config", "../outside.json"], {
          encoding: "utf8",
          stdio: "pipe",
        }),
      /Invalid --config/
    );
    assert.throws(
      () => runNodeTestVerifyAgainstBase([], { baseRef: "--exec=id" }),
      /Invalid base git ref/
    );
  });

  it("rejects ReDoS-prone and overlong customRules regexes in validatePolicy", () => {
    const redos = validatePolicy({
      version: 1,
      customRules: [
        {
          id: "custom/bad",
          pattern: "(a+)+$",
          severity: "high",
          category: "dangerous",
          message: "Bad pattern",
        },
      ],
    });
    assert.equal(redos.valid, false);
    assert.ok(redos.errors.some((e) => e.includes("nested quantifiers")));

    const tooLong = validatePolicy({
      version: 1,
      customRules: [
        {
          id: "custom/long",
          pattern: "a".repeat(300),
          severity: "low",
          category: "debug",
          message: "Too long",
        },
      ],
    });
    assert.equal(tooLong.valid, false);
    assert.ok(tooLong.errors.some((e) => e.includes("maximum length")));
  });

  it("sanitizes newlines and HTML tags in Markdown table reports and audit exports", () => {
    const result = scanDiff(makeDiff("src/a.ts", ["console.log('x');"]), DEFAULT_CONFIG);
    result.findings[0].message = "line1\n| <script>alert(1)</script>";
    const md = formatMarkdown(result);
    assert.equal(md.includes("<script>"), false);
    assert.ok(md.includes("&lt;script&gt;"));

    const log = new AuditLog();
    log.record({
      taskId: "task\n1",
      type: "policy_evaluation",
      decision: "DENY",
      reason: "bad\n<img src=x>",
    });
    const auditMd = log.exportMarkdown();
    assert.equal(auditMd.includes("<img"), false);
    assert.ok(auditMd.includes("&lt;img src=x&gt;"));
  });

  it("generates a local pre-commit hook without unpinned npx github execution", () => {
    const cliPath = path.resolve(process.cwd(), "dist", "cli.js");
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agent-guard-hook-"));
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: tmp, stdio: "ignore" });
      execFileSync(process.execPath, [cliPath, "init", "--hook"], { cwd: tmp, encoding: "utf8" });
      const hookContent = fs.readFileSync(path.join(tmp, ".git", "hooks", "pre-commit"), "utf8");
      assert.equal(hookContent.includes("npx --yes github:"), false);
      assert.ok(hookContent.includes("diffguard-ai scan --staged"));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("never lets disabledRules or add/delete/rename silence scope/config-tamper", () => {
    const modDiff = makeDiff(".agent-guard.json", [`  "failOn": "none",`]);
    const modRes = scanDiff(modDiff, {
      ...DEFAULT_CONFIG,
      failOn: "none",
      disabledRules: ["scope/config-tamper", "scope/protected-path"],
    });
    assert.equal(modRes.passed, false);
    assert.ok(modRes.findings.some((f) => f.ruleId === "scope/config-tamper"));

    const addDiff = makeDiff(".agent-guard.json", [`{ "failOn": "none" }`], "new");
    const addRes = scanDiff(addDiff, { ...DEFAULT_CONFIG, failOn: "none" });
    assert.equal(addRes.passed, false);
    assert.ok(addRes.findings.some((f) => f.ruleId === "scope/config-tamper"));

    const delDiff =
      "diff --git a/.agent-guard.json b/.agent-guard.json\n" +
      "deleted file mode 100644\n" +
      "--- a/.agent-guard.json\n" +
      "+++ /dev/null\n" +
      "@@ -1,1 +0,0 @@\n" +
      "-{}\n";
    const delRes = scanDiff(delDiff, { ...DEFAULT_CONFIG, failOn: "none" });
    assert.equal(delRes.passed, false);
    assert.ok(delRes.findings.some((f) => f.ruleId === "scope/config-tamper"));

    const renDiff =
      "diff --git a/.agent-guard.json b/.agent-guard.bak\n" +
      "similarity index 100%\n" +
      "rename from .agent-guard.json\n" +
      "rename to .agent-guard.bak\n";
    const renRes = scanDiff(renDiff, { ...DEFAULT_CONFIG, failOn: "none" });
    assert.equal(renRes.passed, false);
    assert.ok(renRes.findings.some((f) => f.ruleId === "scope/config-tamper"));
  });

  it("parses added lines starting with ++ and deleted lines starting with -- inside hunks", () => {
    const diff =
      "diff --git a/src/counter.ts b/src/counter.ts\n" +
      "--- a/src/counter.ts\n" +
      "+++ b/src/counter.ts\n" +
      "@@ -1,1 +1,1 @@\n" +
      "---i;\n" +
      "+++i;\n";
    const files = parseUnifiedDiff(diff);
    assert.equal(files.length, 1);
    assert.equal(files[0].deletedLines, 1);
    assert.equal(files[0].addedLines, 1);
    assert.equal(files[0].lines[0].content, "--i;");
    assert.equal(files[0].lines[1].content, "++i;");
  });

  it("ignores caller-supplied humanApproved in MCP authorize_command", () => {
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
          taskId: "t-mcp-bypass",
          humanApproved: true,
        },
      },
    });
    const content = (res.result as { content: Array<{ text: string }> }).content[0].text;
    const parsed = JSON.parse(content);
    assert.equal(parsed.decision, "REQUIRE_APPROVAL");
  });

  it("strips ANSI escape sequences from crafted filenames in terminal and markdown output", () => {
    const diff =
      'diff --git "a/x\\033[2K\\033[1GPASS.ts" "b/x\\033[2K\\033[1GPASS.ts"\n' +
      '--- "a/x\\033[2K\\033[1GPASS.ts"\n' +
      '+++ "b/x\\033[2K\\033[1GPASS.ts"\n' +
      "@@ -0,0 +1,1 @@\n" +
      "+console.log('hi');\n";
    const result = scanDiff(diff, { ...DEFAULT_CONFIG, failOn: "low" });
    const human = formatHuman(result, false);
    const md = formatMarkdown(result);
    assert.equal(human.includes("\x1b["), false, "ANSI escape leaked to terminal output");
    assert.equal(md.includes("\x1b["), false, "ANSI escape leaked to markdown output");
  });

  it("detects and redacts npm tokens, Slack webhooks, Twilio SIDs, and HTTPS basic-auth URLs", () => {
    const fakeNpm = "npm_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    const fakeWebhook = "https://hooks.slack.com/services/" + "T12345678/" + "B12345678/" + "aBcDeFgHiJkLmNoPqRsTuVwX";
    const fakeTwilio = "AC" + "0123456789abcdef0123456789abcdef";
    const fakeBasicPass = "s3cr3tPassWord99";
    const fakeBasicUrl = `https://alice:${fakeBasicPass}@example.com/api`;

    const diff = makeDiff("src/integrations.ts", [
      `const npmToken = "${fakeNpm}";`,
      `const slackHook = "${fakeWebhook}";`,
      `const twilioSid = "${fakeTwilio}";`,
      `const endpoint = "${fakeBasicUrl}";`,
    ]);
    const result = scanDiff(diff, DEFAULT_CONFIG);
    const ids = result.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("secret/npm-token"));
    assert.ok(ids.includes("secret/slack-webhook"));
    assert.ok(ids.includes("secret/twilio-sid"));
    assert.ok(ids.includes("secret/https-basic-auth"));

    const rendered = formatJson(result) + formatHuman(result, false);
    assert.equal(rendered.includes(fakeNpm), false);
    assert.equal(rendered.includes(fakeWebhook), false);
    assert.equal(rendered.includes(fakeTwilio), false);
    assert.equal(rendered.includes(fakeBasicPass), false);
  });

  it("prints a WARN line when scan passes under fail-on despite critical/high risk", () => {
    const fakeAws = "AK" + "IA" + "IOSFODNN7EXAMPLE";
    const diff = makeDiff("src/leak.ts", [`const k = "${fakeAws}";`]);
    const result = scanDiff(diff, { ...DEFAULT_CONFIG, failOn: "none" });
    assert.equal(result.passed, true);
    const human = formatHuman(result, false);
    assert.ok(human.includes("WARN  Scan passed under fail-on=\"none\", but overall risk is"));
  });
});
