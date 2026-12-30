import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { AuditLog } from "./audit.js";

describe("AuditLog continuity, rollback & duplicate detection", () => {
  it("preserves continuous hash chain across simulated process restart", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dg-continuity-"));
    const logPath = path.join(tmp, "audit.jsonl");
    try {
      // Process 1 writes event 1
      const p1 = new AuditLog();
      const e1 = p1.appendToFile(logPath, {
        taskId: "task-1",
        type: "task_started",
        decision: "OK",
        reason: "Process 1 started",
      });

      // Process 2 reloads from disk and appends event 2
      const { log: p2, integrity: load1 } = AuditLog.loadFromFile(logPath);
      assert.equal(load1.valid, true);
      const e2 = p2.appendToFile(logPath, {
        taskId: "task-1",
        type: "task_completed",
        decision: "OK",
        reason: "Process 2 completed",
      });
      assert.equal(e2.prevHash, e1.hash);

      // Process 3 reloads and verifies the full chain
      const { log: p3, integrity: load2 } = AuditLog.loadFromFile(logPath);
      assert.equal(load2.valid, true);
      assert.equal(p3.getEvents().length, 2);
      assert.equal(p3.getEvents()[1].prevHash, e1.hash);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("detects duplicate event records on load", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dg-dup-"));
    const logPath = path.join(tmp, "audit.jsonl");
    try {
      const log = new AuditLog();
      const ev = log.appendToFile(logPath, {
        taskId: "t1",
        type: "policy_evaluation",
        decision: "ALLOW",
        reason: "clean",
      });
      fs.appendFileSync(logPath, JSON.stringify(ev) + "\n", "utf8");

      const loaded = AuditLog.loadFromFile(logPath);
      assert.equal(loaded.integrity.valid, false);
      assert.match(loaded.integrity.reason ?? "", /Duplicate event ID/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("does not mutate in-memory state when disk write fails", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dg-failwrite-"));
    try {
      const log = new AuditLog();
      // Writing to a directory path fails with EISDIR
      assert.throws(() => {
        log.appendToFile(tmp, {
          taskId: "t1",
          type: "scanner_failure",
          decision: "DENY",
          reason: "should roll back",
        });
      });
      assert.equal(log.getEvents().length, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses to continue appending onto a corrupted or broken chain", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dg-corrupt-"));
    const logPath = path.join(tmp, "audit.jsonl");
    try {
      fs.writeFileSync(logPath, '{"broken":\n', "utf8");
      const { log, integrity } = AuditLog.loadFromFile(logPath);
      assert.equal(integrity.valid, false);
      assert.throws(() => {
        log.appendToFile(logPath, {
          taskId: "t1",
          type: "task_completed",
          decision: "OK",
          reason: "must refuse",
        });
      }, /broken or corrupted hash chain/i);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
