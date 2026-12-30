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
    timestamp: event.timestamp,
    taskId: event.taskId,
    type: event.type,
    decision: event.decision,
    reason: event.reason,
    resources: event.resources,
    prevHash: event.prevHash,
  });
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

/**
 * Append-only, hash-chained audit event log with durable JSONL persistence.
 *
 * Security note: local audit logs cannot protect themselves against an attacker
 * who already has write access to the host filesystem. Export logs to immutable
 * external storage for tamper-evident compliance.
 */
export class AuditLog {
  private readonly events: AuditEvent[] = [];

  record(input: {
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
      timestamp: input.timestamp ?? new Date().toISOString(),
      taskId: input.taskId,
      type: input.type,
      decision: input.decision,
      // Always redact secrets before persisting audit events
      reason: redactAllSecrets(input.reason),
      resources: (input.resources ?? []).map((r) => redactAllSecrets(r)),
      prevHash,
    };
    const event: AuditEvent = { ...base, hash: computeEventHash(base) };
    this.events.push(event);
    return event;
  }

  /**
   * Appends a single event as JSONL to `filePath` (append-only, never overwrites).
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
    const event = this.record(input);
    const dir = path.dirname(path.resolve(filePath));
    fs.mkdirSync(dir, { recursive: true });
    fs.appendFileSync(filePath, JSON.stringify(event) + "\n", {
      encoding: "utf8",
      flag: "a",
      mode: 0o600,
    });
    return event;
  }

  /**
   * Loads events from an append-only JSONL file and verifies the SHA-256 hash
   * chain, reporting corrupted/truncated JSON lines or reordered/tampered records.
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

    return { log, corruptedLines, integrity: log.verifyIntegrity() };
  }

  getEvents(): readonly AuditEvent[] {
    return [...this.events];
  }

  verifyIntegrity(): AuditIntegrityResult {
    let expectedPrev = "GENESIS";
    for (let i = 0; i < this.events.length; i += 1) {
      const ev = this.events[i];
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
      "# Agent Guard Audit Log",
      "",
      "| Timestamp | Task | Type | Decision | Reason |",
      "|---|---|---|---|---|",
    ];
    for (const ev of this.events) {
      lines.push(
        `| ${ev.timestamp} | ${ev.taskId} | ${ev.type} | ${ev.decision} | ${ev.reason.replace(/\|/g, "\\|")} |`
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
<head><meta charset="utf-8"><title>Agent Guard Audit Log</title></head>
<body>
<h1>Agent Guard Audit Log</h1>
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
