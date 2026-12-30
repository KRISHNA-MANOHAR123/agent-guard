import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { AuditLog } from "./audit.js";
import { authorizeOperation } from "./auth.js";
import { DEFAULT_CONFIG } from "./config.js";
import { parseUnifiedDiff, parseUnifiedDiffStrict, unquoteGitPath } from "./diff.js";
import { validateGlobPattern, validateSafeRelativePath } from "./glob.js";
import { migrateLegacyConfig, policyToConfig, validatePolicy } from "./policy.js";
import { formatHtml, formatMarkdown, formatSarif } from "./report.js";
import { assessRisk } from "./risk.js";
import { scanDiff } from "./scanner.js";
import { evaluateTaskScope, revokeTaskScope, validateFilesAgainstScope } from "./scope.js";
import { EXIT_CODES } from "./types.js";

function makeDiff(filePath: string, addedLines: string[], deletedLines: string[] = []): string {
  const header = `diff --git a/${filePath} b/${filePath}\n--- a/${filePath}\n+++ b/${filePath}\n@@ -1,${Math.max(1, deletedLines.length)} +1,${Math.max(1, addedLines.length)} @@\n`;
  const dels = deletedLines.map((l) => `-${l}`).join("\n");
  const adds = addedLines.map((l) => `+${l}`).join("\n");
  return header + (dels ? dels + "\n" : "") + (adds ? adds + "\n" : "");
}

describe("Agent Guard 2.0 — secret & redaction hardening", () => {
  it("scans test files for secrets (no broad test exclusion)", () => {
    const fakeJwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const fakePass = "Test" + "Secret" + "Password99!";
    const diff = makeDiff("src/auth.test.ts", [
      `const token = "${fakeJwt}";`,
      `DB_PASSWORD=${fakePass}`,
    ]);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    const ids = res.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("secret/jwt"));
    assert.ok(ids.includes("secret/unquoted-env-assignment"));
    const serialized = JSON.stringify(res);
    assert.equal(serialized.includes(fakeJwt), false);
    assert.equal(serialized.includes(fakePass), false);
  });

  it("detects and redacts connection strings and Authorization headers", () => {
    const fakeDbPass = "DbPass" + "123456!";
    const fakeBearer = "BearerTok" + "enAbCdEf1234567890";
    const diff = makeDiff("src/db.ts", [
      `const url = "postgres://admin:${fakeDbPass}@db.internal:5432/app";`,
      `headers["Authorization"] = "Bearer ${fakeBearer}";`,
    ]);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    const ids = res.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("secret/connection-string"));
    assert.ok(ids.includes("secret/auth-header"));
    const serialized = JSON.stringify(res);
    assert.equal(serialized.includes(fakeDbPass), false);
    assert.equal(serialized.includes(fakeBearer), false);
  });

  it("tracks and redacts multiline private-key blocks without leaking body", () => {
    const fakeBody = "MIIEowIBAAKCAQEA" + "FakeBodyMaterial123456";
    const diff = makeDiff("config/key.pem", [
      "-----BEGIN " + "RSA PRIVATE KEY-----",
      fakeBody,
      "-----END " + "RSA PRIVATE KEY-----",
    ]);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.ok(res.findings.some((f) => f.ruleId === "secret/private-key"));
    assert.equal(JSON.stringify(res).includes(fakeBody), false);
  });
});

describe("Agent Guard 2.0 — diff parsing & path security", () => {
  it("decodes Git quoted UTF-8 filenames and handles CRLF", () => {
    assert.equal(unquoteGitPath('"docs/caf\\303\\251.md"'), "docs/café.md");
    const crlf =
      'diff --git "a/docs/caf\\303\\251.md" "b/docs/caf\\303\\251.md"\r\n' +
      '--- "a/docs/caf\\303\\251.md"\r\n' +
      '+++ "b/docs/caf\\303\\251.md"\r\n' +
      "@@ -1,1 +1,1 @@\r\n" +
      "+hello\r\n";
    const files = parseUnifiedDiff(crlf);
    assert.equal(files.length, 1);
    assert.equal(files[0].path, "docs/café.md");
  });

  it("reports error on malformed non-empty diff instead of silent clean scan", () => {
    const res = parseUnifiedDiffStrict("not a valid unified diff at all");
    assert.ok(res.error);
    assert.equal(res.files.length, 0);
  });

  it("rejects traversal, absolute paths, Windows drive letters, and null bytes", () => {
    assert.equal(validateSafeRelativePath("../secret.txt").valid, false);
    assert.equal(validateSafeRelativePath("/etc/passwd").valid, false);
    assert.equal(validateSafeRelativePath("C:\\Windows\\System32").valid, false);
    assert.equal(validateSafeRelativePath("src/a\0b.ts").valid, false);
    assert.equal(validateSafeRelativePath("src/auth/login.ts").valid, true);
    assert.equal(validateGlobPattern("../**").valid, false);
    assert.equal(validateGlobPattern("src/**/*.ts").valid, true);
  });
});

describe("Agent Guard 2.0 — test integrity & protected paths", () => {
  it("fails default scan when protected path (.github/workflows) is modified", () => {
    const diff = makeDiff(".github/workflows/ci.yml", ["run: echo changed"]);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.equal(res.passed, false);
    const finding = res.findings.find((f) => f.ruleId === "scope/protected-path");
    assert.ok(finding);
    assert.equal(finding.severity, "high");
  });

  it("detects removed assertions, silenced checkers, and fake CI success", () => {
    const diff =
      makeDiff("src/math.test.ts", ["// updated"], ['expect(add(1, 2)).toBe(3);']) +
      makeDiff("src/app.ts", ["// @ts-ignore", "const x = 1;"]) +
      makeDiff(".github/workflows/test.yml", ["run: npm test || true"]);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    const ids = res.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("test/removed-assertion"));
    assert.ok(ids.includes("test/checker-silenced"));
    assert.ok(ids.includes("test/fake-success"));
  });

  it("detects lowered strictness/coverage thresholds", () => {
    const diff = makeDiff("tsconfig.json", ['  "strict": false,']);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    assert.ok(res.findings.some((f) => f.ruleId === "test/config-weakened"));
  });

  it("supports inline suppression with required reason and records it", () => {
    const diff = makeDiff("src/app.ts", [
      "console.log('startup'); // agent-guard-ignore: debug/console-log reason: intentional CLI banner",
    ]);
    const res = scanDiff(diff, { ...DEFAULT_CONFIG, failOn: "low" });
    assert.equal(res.passed, true);
    assert.equal(res.suppressions?.length, 1);
    assert.equal(res.suppressions?.[0].reason, "intentional CLI banner");
  });
});

describe("Agent Guard 2.0 — policy, scope, authorization, audit & risk", () => {
  it("validates policy v1 schema and migrates legacy config", () => {
    const migrated = migrateLegacyConfig(DEFAULT_CONFIG);
    const validation = validatePolicy(migrated);
    assert.equal(validation.valid, true);
    const back = policyToConfig(migrated, DEFAULT_CONFIG);
    assert.equal(back.maxFiles, DEFAULT_CONFIG.maxFiles);

    const invalid = validatePolicy({ version: 2, policies: { protectedPaths: ["../bad"] } });
    assert.equal(invalid.valid, false);
    assert.ok(invalid.errors.length >= 2);
  });

  it("enforces task scope expiration, revocation, and command authorization", () => {
    const now = new Date("2026-12-30T10:00:00.000Z");
    const scope = {
      taskId: "auth-refactor",
      allowedPaths: ["src/auth/**"],
      deniedPaths: [".env*"],
      requireApprovalPaths: ["package.json"],
      createdAt: now.toISOString(),
      expiresAt: "2026-12-30T12:00:00.000Z",
    };

    assert.equal(evaluateTaskScope(scope, "src/auth/login.ts", now).decision, "allow");
    assert.equal(evaluateTaskScope(scope, ".env.local", now).decision, "deny");
    assert.equal(evaluateTaskScope(scope, "package.json", now).decision, "require-approval");
    assert.equal(evaluateTaskScope(scope, "src/other/index.ts", now).decision, "deny");
    assert.equal(validateFilesAgainstScope(scope, ["src/auth/a.ts"], now).valid, true);

    const revoked = revokeTaskScope(scope);
    assert.equal(evaluateTaskScope(revoked, "src/auth/login.ts", now).decision, "deny");

    // Authorization evaluator requires approval for exec/delete/network and fails closed
    const execReq = authorizeOperation(
      { tool: "shell", operation: "exec", command: "rm -rf build", taskId: "auth-refactor" },
      scope,
      now
    );
    assert.equal(execReq.decision, "REQUIRE_APPROVAL");
    const missingTool = authorizeOperation({ tool: "", operation: "read", taskId: "t" }, scope, now);
    assert.equal(missingTool.decision, "DENY");
    assert.equal(missingTool.failClosed, true);
  });

  it("maintains tamper-evident hash chain and redacts secrets in AuditLog", () => {
    const log = new AuditLog();
    const fakeKey = "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";
    log.record({
      taskId: "t1",
      type: "security_finding",
      decision: "BLOCK",
      reason: `Found key ${fakeKey}`,
      resources: ["src/app.ts"],
    });
    assert.equal(log.verifyIntegrity().valid, true);
    assert.equal(log.exportJson().includes(fakeKey), false);
    assert.equal(log.exportMarkdown().includes(fakeKey), false);
    assert.equal(log.exportHtml().includes(fakeKey), false);
  });

  it("computes deterministic risk assessment with critical override and safe reports", () => {
    const fakeAws = "AK" + "IA" + "IOSFODNN7EXAMPLE";
    const diff = makeDiff("src/aws.ts", [`const k = "${fakeAws}";`]);
    const res = scanDiff(diff, DEFAULT_CONFIG);
    const risk = assessRisk(res.findings);
    assert.equal(risk.level, "critical");
    assert.equal(risk.criticalOverride, true);

    const html = formatHtml(res);
    assert.equal(html.includes(fakeAws), false);
    assert.ok(html.includes("<!DOCTYPE html>"));

    const md = formatMarkdown(res);
    assert.ok(md.includes("# Agent Guard Scan Report"));

    const sarif = JSON.parse(formatSarif(res));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].results[0].ruleId, "secret/aws-access-key");
  });

  it("returns explicit exit code 3 on malformed stdin diff", () => {
    const cliPath = path.resolve(process.cwd(), "dist", "cli.js");
    let code = 0;
    try {
      execFileSync(process.execPath, [cliPath, "scan", "--stdin"], {
        input: "garbage non-diff text",
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch (err: unknown) {
      code = (err as { status: number }).status;
    }
    assert.equal(code, EXIT_CODES.SCAN_FAILURE);
  });

  it("validates a policy JSON file via CLI policy validate", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ag-policy-"));
    try {
      const p = path.join(tmp, ".agent-guard-policy.json");
      fs.writeFileSync(p, JSON.stringify({ version: 1, profile: "strict" }), "utf8");
      const cliPath = path.resolve(process.cwd(), "dist", "cli.js");
      const out = execFileSync(process.execPath, [cliPath, "policy", "validate", "--config", p], {
        cwd: tmp,
        encoding: "utf8",
      });
      assert.ok(out.includes("Policy valid"));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
