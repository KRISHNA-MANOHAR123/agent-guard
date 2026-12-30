import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { authorizeOperation, parseShellCommand, type AuthRequest } from "./auth.js";
import { DEFAULT_CONFIG } from "./config.js";
import { formatHtml } from "./report.js";
import { scanDiff } from "./scanner.js";

describe("Targeted remediation — package & lockfile sync", () => {
  it("keeps package.json and package-lock.json versions synchronized", () => {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "package.json"), "utf8"));
    const lock = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "package-lock.json"), "utf8"));
    assert.equal(lock.version, pkg.version);
    assert.equal(lock.packages[""].version, pkg.version);
  });
});

describe("Targeted remediation — adversarial authorization & shell parsing", () => {
  it("fails closed on invalid/malformed authorizeOperation inputs", () => {
    assert.equal(authorizeOperation(null as unknown as AuthRequest).failClosed, true);
    assert.equal(authorizeOperation({ tool: "Bash", operation: "exec", taskId: "" }).failClosed, true);
    assert.equal(
      authorizeOperation({
        tool: "Bash",
        operation: "sudo-bypass" as AuthRequest["operation"],
        taskId: "t1",
      }).failClosed,
      true
    );
    assert.equal(
      authorizeOperation({
        tool: "Bash",
        operation: "exec",
        taskId: "t1",
        humanApproved: "true" as unknown as boolean,
      }).failClosed,
      true
    );
    assert.equal(
      authorizeOperation({
        tool: "Bash",
        operation: "exec",
        taskId: "t1",
        command: 123 as unknown as string,
      }).failClosed,
      true
    );
    assert.equal(
      authorizeOperation({
        tool: "Bash",
        operation: "exec",
        taskId: "t1",
        command: 'echo "unclosed',
      }).failClosed,
      true
    );
  });

  it("parses background &, redirections, and CRLF newlines conservatively", () => {
    const p1 = parseShellCommand("node app.js & echo ok");
    assert.ok(p1.operators.includes("&"));

    const p2 = parseShellCommand("echo hi >> /tmp/out\r\nwhoami");
    assert.ok(p2.operators.includes(">>"));
    assert.ok(p2.operators.includes("\\n"));

    const p3 = parseShellCommand('echo "unterminated');
    assert.equal(p3.unclosedQuote, true);
  });

  it("escapes untrusted HTML content in HTML reports (XSS prevention)", () => {
    const diff =
      "diff --git a/src/xss.ts b/src/xss.ts\n" +
      "--- a/src/xss.ts\n+++ b/src/xss.ts\n" +
      "@@ -1,1 +1,1 @@\n" +
      '+console.log("<script>alert(1)</script>");\n';
    const res = scanDiff(diff, { ...DEFAULT_CONFIG, failOn: "low" });
    const html = formatHtml(res);
    assert.equal(html.includes("<script>alert(1)</script>"), false);
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  });
});
