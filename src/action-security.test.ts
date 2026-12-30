import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { formatHuman, formatJson } from "./format.js";
import { formatHtml, formatMarkdown, formatSarif } from "./report.js";
import { scanDiff } from "./scanner.js";
import { DEFAULT_CONFIG } from "./config.js";
import { EXIT_CODES } from "./types.js";

describe("GitHub Action (action.yml) security audit", () => {
  const actionPath = path.resolve(process.cwd(), "action.yml");
  const content = fs.readFileSync(actionPath, "utf8");

  it("never interpolates ${{ inputs.* }} directly inside run: blocks", () => {
    const lines = content.split(/\r?\n/);
    const runBlocks: string[] = [];
    for (let i = 0; i < lines.length; i += 1) {
      const m = /^(\s*)run:\s*\|\s*$/.exec(lines[i]);
      if (!m) continue;
      const baseIndent = m[1].length;
      const blockLines: string[] = [];
      for (let j = i + 1; j < lines.length; j += 1) {
        const cur = lines[j];
        if (cur.trim().length === 0) {
          blockLines.push(cur);
          continue;
        }
        const curIndent = /^(\s*)/.exec(cur)?.[1].length ?? 0;
        if (curIndent <= baseIndent) break;
        blockLines.push(cur);
      }
      runBlocks.push(blockLines.join("\n"));
    }
    assert.ok(runBlocks.length >= 2, "expected composite run: blocks");
    for (const block of runBlocks) {
      assert.equal(
        /\$\{\{\s*inputs\./.test(block),
        false,
        "action.yml must pass inputs via env:, never direct shell interpolation"
      );
      assert.equal(
        /\beval\b/.test(block),
        false,
        "action.yml must never use shell eval"
      );
    }
  });

  it("validates fail-on, format, json boolean, base, config, and allow inputs", () => {
    assert.ok(content.includes("critical|high|medium|low|none"));
    assert.ok(content.includes("human|json|markdown|html|sarif"));
    assert.ok(content.includes('true|false|""'));
    assert.ok(content.includes("INPUT_BASE"));
    assert.ok(content.includes("INPUT_CONFIG"));
    assert.ok(content.includes("INPUT_ALLOW"));
    assert.ok(
      /@[0-9a-f]{40}/.test(content),
      "third-party action must be pinned to a 40-char commit SHA"
    );
  });

  it("CLI rejects invalid fail-on and format injection payloads cleanly with exit 2", () => {
    const cliPath = path.resolve(process.cwd(), "dist", "cli.js");
    const badFailOn = spawnSync(
      process.execPath,
      [cliPath, "scan", "--stdin", "--fail-on", "high; echo pwned"],
      { input: "", encoding: "utf8" }
    );
    assert.equal(badFailOn.status, EXIT_CODES.INVALID_CONFIG);

    const badFormat = spawnSync(
      process.execPath,
      [cliPath, "scan", "--stdin", "--format", "json$(id)"],
      { input: "", encoding: "utf8" }
    );
    assert.equal(badFormat.status, EXIT_CODES.INVALID_CONFIG);
  });
});

describe("Cross-format redaction audit (Terminal, JSON, Markdown, HTML, SARIF)", () => {
  it("never leaks synthetic secrets in any of the 5 output formats", () => {
    const fakeOpenAI = "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";
    const fakeAws = "AK" + "IA" + "IOSFODNN7EXAMPLE";
    const fakePrivBody = "MIIEowIBAAKCAQEA" + "SyntheticPrivateKeyBody99";
    const diff =
      "diff --git a/src/leak.ts b/src/leak.ts\n" +
      "--- a/src/leak.ts\n+++ b/src/leak.ts\n" +
      "@@ -1,1 +1,5 @@\n" +
      `+const a = "${fakeOpenAI}"; const b = "${fakeAws}";\n` +
      "+-----BEGIN " + "RSA PRIVATE KEY-----\n" +
      `+${fakePrivBody}\n` +
      "+-----END " + "RSA PRIVATE KEY-----\n" +
      "+const ok = true;\n";

    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(res.passed, false);

    const outputs = [
      formatHuman(res, false),
      formatJson(res),
      formatMarkdown(res),
      formatHtml(res),
      formatSarif(res),
    ];

    for (const out of outputs) {
      assert.equal(out.includes(fakeOpenAI), false, "OpenAI key leaked");
      assert.equal(out.includes(fakeAws), false, "AWS key leaked");
      assert.equal(out.includes(fakePrivBody), false, "Private key body leaked");
    }
  });
});
