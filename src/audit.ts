import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { redactAllSecrets } from "./rules.js";

export type AuditEventType =
  | "task_started"
  | "task_completed"
  | "files_changed"
  | "policy_evaluation"
  | "security_finding"
  | "authorization_decision"
  | "human_approval"
  | "test_integrity_result"
  | "scanner_failure";

export interface AuditEvent {
  id: string;
  seq?: number;
  timestamp: string;
  taskId: string;
  type: AuditEventType;
  decision: string;
  reason: string;
  resources: string[];
  prevHash: string;
  hash: string;
}

export interface AuditIntegrityResult {
  valid: boolean;
  brokenAtIndex?: number;
  reason?: string;
}

export interface AuditLoadResult {
  log: AuditLog;
  integrity: AuditIntegrityResult;
  corruptedLines: number[];
}

function computeEventHash(event: Omit<AuditEvent, "hash">): string {
  const payload = JSON.stringify({
    id: event.id,
    ...(event.seq !== undefined ? { seq: event.seq } : {}),
    timestamp: event.timestamp,
    taskId: event.taskId,
    type: event.type,
    decision: event.decision,
    reason: event.reason,
    resources: event.resources,
    prevHash: event.prevHash,
  });
  const key = process.env.AGENT_GUARD_AUDIT_KEY;
  if (key && key.length > 0) {
    return crypto.createHmac("sha256", key).update(payload, "utf8").digest("hex");
  }
  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

function isValidEventShape(obj: unknown): obj is AuditEvent {
  if (typeof obj !== "object" || obj === null) return false;
  const e = obj as Record<string, unknown>;
  return (
    typeof e.id === "string" &&
    typeof e.timestamp === "string" &&
    typeof e.taskId === "string" &&
    typeof e.type === "string" &&
    typeof e.decision === "string" &&
    typeof e.reason === "string" &&
    Array.isArray(e.resources) &&
    typeof e.prevHash === "string" &&
    typeof e.hash === "string"
  );
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;

function escapeMarkdownCell(value: string): string {
  return value
    .replace(CONTROL_CHARS_RE, "")
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/`/g, "\\`")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\|/g, "\\|");
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

/**
 * Append-only, hash-chained audit event log with durable JSONL persistence.
 *
 * Security invariants:
 * - Redacts secrets before serialization.
 * - Never mutates in-memory state if the disk append fails.
 * - Refuses to append onto an already corrupted or broken hash chain.
 * - Detects corrupted/truncated lines, tampered payloads, reordered records,
 *   and duplicate event IDs.
 *
 * Threat-model note: local JSONL logs cannot protect themselves against an
 * attacker who already controls the host filesystem. Export logs to immutable
 * external storage for tamper-proof compliance.
 */
export class AuditLog {
  private readonly events: AuditEvent[] = [];
  private integrityBroken = false;

  private buildEvent(input: {
    taskId: string;
    type: AuditEventType;
    decision: string;
    reason: string;
    resources?: string[];
    timestamp?: string;
  }): AuditEvent {
    const prevHash = this.events.length > 0 ? this.events[this.events.length - 1].hash : "GENESIS";
    const base: Omit<AuditEvent, "hash"> = {
      id: crypto.randomUUID(),
      seq: this.events.length,
      timestamp: input.timestamp ?? new Date().toISOString(),
      taskId: input.taskId,
      type: input.type,
      decision: input.decision,
      reason: redactAllSecrets(input.reason),
      resources: (input.resources ?? []).map((r) => redactAllSecrets(r)),
      prevHash,
    };
    return { ...base, hash: computeEventHash(base) };
  }

  record(input: {
    taskId: string;
    type: AuditEventType;
    decision: string;
    reason: string;
    resources?: string[];
    timestamp?: string;
  }): AuditEvent {
    if (this.integrityBroken) {
      throw new Error("Cannot append to an AuditLog with a broken or corrupted hash chain.");
    }
    const event = this.buildEvent(input);
    this.events.push(event);
    return event;
  }

  /**
   * Acquires an exclusive lockfile (`wx` atomic open) to serialize concurrent
   * writers across processes and prevent hash-chain forks.
   */
  private static withLock<T>(filePath: string, fn: () => T, timeoutMs = 5000): T {
    const lockPath = `${path.resolve(filePath)}.lock`;
    const dir = path.dirname(lockPath);
    fs.mkdirSync(dir, { recursive: true });
    const deadline = Date.now() + timeoutMs;
    const sleepBuf = new Int32Array(new SharedArrayBuffer(4));

    const lockToken = `${process.pid}:${Date.now()}:${crypto.randomUUID()}`;
    let fd: number | null = null;
    while (fd === null) {
      try {
        fd = fs.openSync(lockPath, "wx", 0o600);
        fs.writeFileSync(fd, `${lockToken}\n`, "utf8");
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code !== "EEXIST") throw err;
        // Reclaim stale lock only if older than 10s and owning PID is no longer alive
        try {
          const stat = fs.lstatSync(lockPath);
          if (Date.now() - stat.mtimeMs > 10_000) {
            const existing = fs.readFileSync(lockPath, "utf8").trim();
            const ownerPid = Number.parseInt(existing.split(":")[0] ?? "", 10);
            if (!isProcessAlive(ownerPid)) {
              const afterCheck = fs.readFileSync(lockPath, "utf8").trim();
              if (afterCheck === existing) {
                fs.unlinkSync(lockPath);
                continue;
              }
            }
          }
        } catch {
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error(`Timed out acquiring AuditLog lock: ${lockPath}`);
        }
        Atomics.wait(sleepBuf, 0, 0, 15);
      }
    }

    try {
      return fn();
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
      try {
        const current = fs.readFileSync(lockPath, "utf8").trim();
        if (current === lockToken) {
          fs.unlinkSync(lockPath);
        }
      } catch {
        // ignore unlink error
      }
    }
  }

  /**
   * Appends a single event as JSONL to `filePath` (append-only, never overwrites).
   * Uses an exclusive lockfile to prevent concurrent multi-process hash-chain forks.
   * In-memory state is updated ONLY after the disk write succeeds.
   */
  appendToFile(
    filePath: string,
    input: {
      taskId: string;
      type: AuditEventType;
      decision: string;
      reason: string;
      resources?: string[];
      timestamp?: string;
    }
  ): AuditEvent {
    if (this.integrityBroken) {
      throw new Error("Cannot append to an AuditLog with a broken or corrupted hash chain.");
    }
    return AuditLog.withLock(filePath, () => {
      // Refresh chain tail from disk if another writer appended since our last read
      if (fs.existsSync(filePath)) {
        const onDisk = AuditLog.loadFromFile(filePath);
        if (!onDisk.integrity.valid) {
          this.integrityBroken = true;
          throw new Error(
            `Refusing to append to corrupted audit log: ${onDisk.integrity.reason ?? "integrity check failed"}`
          );
        }
        if (onDisk.log.events.length > this.events.length) {
          this.events.length = 0;
          this.events.push(...onDisk.log.events);
        }
      }
      const event = this.buildEvent(input);
      fs.appendFileSync(filePath, JSON.stringify(event) + "\n", {
        encoding: "utf8",
        flag: "a",
        mode: 0o600,
      });
      this.events.push(event);
      return event;
    });
  }

  /**
   * Loads events from an append-only JSONL file and verifies the SHA-256 hash
   * chain, reporting corrupted/truncated JSON lines, duplicates, or tampering.
   */
  static loadFromFile(filePath: string): AuditLoadResult {
    const log = new AuditLog();
    const corruptedLines: number[] = [];

    if (!fs.existsSync(filePath)) {
      return { log, integrity: { valid: true }, corruptedLines };
    }

    const raw = fs.readFileSync(filePath, "utf8");
    const lines = raw.split(/\r?\n/);

    for (let i = 0; i < lines.length; i += 1) {
      const trimmed = lines[i].trim();
      if (!trimmed) continue;
      try {
        const parsed: unknown = JSON.parse(trimmed);
        if (!isValidEventShape(parsed)) {
          corruptedLines.push(i + 1);
          continue;
        }
        log.events.push(parsed);
      } catch {
        corruptedLines.push(i + 1);
      }
    }

    if (corruptedLines.length > 0) {
      log.integrityBroken = true;
      return {
        log,
        corruptedLines,
        integrity: {
          valid: false,
          brokenAtIndex: corruptedLines[0] - 1,
          reason: `Corrupted or truncated JSONL record(s) at line(s): ${corruptedLines.join(", ")}.`,
        },
      };
    }

    const integrity = log.verifyIntegrity();
    if (!integrity.valid) {
      log.integrityBroken = true;
    }
    return { log, corruptedLines, integrity };
  }

  getEvents(): readonly AuditEvent[] {
    return [...this.events];
  }

  verifyIntegrity(): AuditIntegrityResult {
    let expectedPrev = "GENESIS";
    const seenIds = new Set<string>();

    for (let i = 0; i < this.events.length; i += 1) {
      const ev = this.events[i];
      if (seenIds.has(ev.id)) {
        return {
          valid: false,
          brokenAtIndex: i,
          reason: `Duplicate event ID "${ev.id}" detected at index ${i}.`,
        };
      }
      seenIds.add(ev.id);

      if (ev.seq !== undefined && ev.seq !== i) {
        return {
          valid: false,
          brokenAtIndex: i,
          reason: `Sequence discontinuity at index ${i}: expected seq ${i}, got ${ev.seq}.`,
        };
      }

      if (ev.prevHash !== expectedPrev) {
        return {
          valid: false,
          brokenAtIndex: i,
          reason: `Hash chain break at index ${i}: expected prevHash ${expectedPrev}, got ${ev.prevHash}.`,
        };
      }
      const { hash, ...rest } = ev;
      const computed = computeEventHash(rest);
      if (computed !== hash) {
        return {
          valid: false,
          brokenAtIndex: i,
          reason: `Event hash mismatch at index ${i}.`,
        };
      }
      expectedPrev = hash;
    }
    return { valid: true };
  }

  exportJson(): string {
    return JSON.stringify(
      {
        version: 1,
        integrity: this.verifyIntegrity(),
        events: this.events,
      },
      null,
      2
    );
  }

  exportMarkdown(): string {
    const lines = [
      "# DiffGuard Audit Log",
      "",
      "| Timestamp | Task | Type | Decision | Reason |",
      "|---|---|---|---|---|",
    ];
    for (const ev of this.events) {
      lines.push(
        `| ${escapeMarkdownCell(ev.timestamp)} | ${escapeMarkdownCell(ev.taskId)} | ${escapeMarkdownCell(ev.type)} | ${escapeMarkdownCell(ev.decision)} | ${escapeMarkdownCell(ev.reason)} |`
      );
    }
    return lines.join("\n") + "\n";
  }

  exportHtml(): string {
    const rows = this.events
      .map(
        (ev) =>
          `<tr><td>${escapeHtml(ev.timestamp)}</td><td>${escapeHtml(ev.taskId)}</td><td>${escapeHtml(ev.type)}</td><td>${escapeHtml(ev.decision)}</td><td>${escapeHtml(ev.reason)}</td></tr>`
      )
      .join("\n");
    return `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>DiffGuard Audit Log</title></head>
<body>
<h1>DiffGuard Audit Log</h1>
<table border="1" cellpadding="6" cellspacing="0">
<thead><tr><th>Timestamp</th><th>Task</th><th>Type</th><th>Decision</th><th>Reason</th></tr></thead>
<tbody>
${rows}
</tbody>
</table>
</body>
</html>
`;
  }
}
