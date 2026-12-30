import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { AuditLog } from "./audit.js";

describe("Durable JSONL AuditLog persistence & integrity", () => {
  it("appends events, reloads cleanly, verifies hash chain, and redacts secrets", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ag-audit-"));
    const logPath = path.join(tmp, "events.jsonl");
    const fakeKey = "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";
    try {
      const log = new AuditLog();
      log.appendToFile(logPath, {
        taskId: "t1",
        type: "security_finding",
        decision: "BLOCK",
        reason: `Secret leaked: ${fakeKey}`,
        resources: ["src/a.ts"],
      });
      log.appendToFile(logPath, {
        taskId: "t1",
        type: "authorization_decision",
        decision: "DENY",
        reason: "Blocked rm -rf /",
        resources: ["Bash"],
      });

      const raw = fs.readFileSync(logPath, "utf8");
      assert.equal(raw.includes(fakeKey), false, "raw secret must never hit disk");

      const loaded = AuditLog.loadFromFile(logPath);
      assert.equal(loaded.integrity.valid, true);
      assert.equal(loaded.log.getEvents().length, 2);
      assert.equal(loaded.corruptedLines.length, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("detects corrupted/truncated lines, tampered content, and reordered records", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ag-audit-tamper-"));
    const logPath = path.join(tmp, "events.jsonl");
    try {
      const log = new AuditLog();
      log.appendToFile(logPath, { taskId: "t1", type: "task_started", decision: "OK", reason: "start" });
      log.appendToFile(logPath, { taskId: "t1", type: "task_completed", decision: "OK", reason: "done" });

      // 1. Truncated / corrupted JSON line
      fs.appendFileSync(logPath, '{"id":"broken"\n', "utf8");
      const corrupt = AuditLog.loadFromFile(logPath);
      assert.equal(corrupt.integrity.valid, false);
      assert.deepEqual(corrupt.corruptedLines, [3]);

      // 2. Tampered content (valid JSON, wrong hash)
      const lines = fs.readFileSync(logPath, "utf8").trim().split("\n").slice(0, 2);
      const ev0 = JSON.parse(lines[0]);
      ev0.reason = "TAMPERED";
      fs.writeFileSync(logPath, [JSON.stringify(ev0), lines[1]].join("\n") + "\n", "utf8");
      const tampered = AuditLog.loadFromFile(logPath);
      assert.equal(tampered.integrity.valid, false);

      // 3. Reordered records
      fs.writeFileSync(logPath, [lines[1], lines[0]].join("\n") + "\n", "utf8");
      const reordered = AuditLog.loadFromFile(logPath);
      assert.equal(reordered.integrity.valid, false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("Claude hook writes redacted DENY decision to AGENT_GUARD_AUDIT_LOG", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ag-hook-audit-"));
    const logPath = path.join(tmp, "hook.jsonl");
    const hookPath = path.resolve(process.cwd(), "plugins", "claude", "hook.mjs");
    try {
      const res = spawnSync(process.execPath, [hookPath], {
        input: JSON.stringify({
          tool_name: "Bash",
          session_id: "s1",
          tool_input: { command: "rm -rf /" },
        }),
        env: { ...process.env, AGENT_GUARD_AUDIT_LOG: logPath },
        encoding: "utf8",
      });
      assert.equal(res.status, 2);
      const loaded = AuditLog.loadFromFile(logPath);
      assert.equal(loaded.integrity.valid, true);
      assert.equal(loaded.log.getEvents().length, 1);
      assert.equal(loaded.log.getEvents()[0].decision, "DENY");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
