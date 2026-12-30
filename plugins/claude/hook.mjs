#!/usr/bin/env node
/**
 * Claude Code PreToolUse / Stop hook adapter for Agent Guard.
 *
 * Reads Claude Code's hook JSON payload from stdin:
 * - For `Bash`: evaluates command via `authorizeOperation()`
 * - For `Write` / `Edit` / `MultiEdit`: resolves relative OR absolute paths
 *   against cwd/project root and blocks protected paths or repo escapes.
 *
 * Exit codes (Claude Code hook convention):
 * - 0: allow operation
 * - 2: block operation (stderr reason is fed back to Claude)
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  AuditLog,
  authorizeOperation,
  DEFAULT_CONFIG,
  matchesAnyGlob,
  normalizePath,
  scanDiff,
} from "../../dist/index.js";

function recordAudit(taskId, decision, reason, resources) {
  const logPath = process.env.AGENT_GUARD_AUDIT_LOG;
  if (!logPath) return;
  try {
    const { log } = AuditLog.loadFromFile(logPath);
    log.appendToFile(logPath, {
      taskId,
      type: "authorization_decision",
      decision,
      reason,
      resources,
    });
  } catch {
    // Do not mask the primary authorization decision if audit sink is unwritable
  }
}

function readStdin() {
  try {
    return fs.readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

const raw = readStdin().trim();
if (!raw) {
  process.exit(0);
}

let payload;
try {
  payload = JSON.parse(raw);
} catch {
  console.error("agent-guard hook: invalid JSON payload on stdin (fail-closed).");
  process.exit(2);
}

const toolName = String(payload.tool_name || payload.tool || "");
const toolInput = payload.tool_input || {};

if (toolName === "Bash" && typeof toolInput.command === "string") {
  const res = authorizeOperation({
    tool: "Bash",
    operation: "exec",
    command: toolInput.command,
    taskId: String(payload.session_id || "claude-session"),
  });
  if (res.decision === "DENY") {
    recordAudit(res.taskId, "DENY", res.reason, ["Bash"]);
    console.error(`agent-guard blocked command: ${res.reason}`);
    process.exit(2);
  }
  if (res.decision === "REQUIRE_APPROVAL") {
    recordAudit(res.taskId, "REQUIRE_APPROVAL", res.reason, ["Bash"]);
    console.error(`agent-guard requires approval for command: ${res.reason}`);
    process.exit(2);
  }
  recordAudit(res.taskId, "ALLOW", res.reason, ["Bash"]);
  process.exit(0);
}

if (
  (toolName === "Write" || toolName === "Edit" || toolName === "MultiEdit") &&
  typeof toolInput.file_path === "string"
) {
  const repoRoot = path.resolve(String(payload.cwd || process.cwd()));
  const rawPath = toolInput.file_path;
  const resolved = path.isAbsolute(rawPath)
    ? path.resolve(rawPath)
    : path.resolve(repoRoot, rawPath);

  const rel = path.relative(repoRoot, resolved);
  const relNorm = normalizePath(rel);

  // Block path escapes outside the repository root (unless empty = repo root)
  if (relNorm.startsWith("../") || relNorm === ".." || path.isAbsolute(rel)) {
    console.error(
      `agent-guard blocked edit outside repository boundary: "${rawPath}".`
    );
    process.exit(2);
  }

  if (matchesAnyGlob(relNorm, DEFAULT_CONFIG.protectedPaths)) {
    recordAudit(
      String(payload.session_id || "claude-session"),
      "DENY",
      `Protected path edit blocked: ${relNorm}`,
      [relNorm]
    );
    console.error(
      `agent-guard blocked edit to protected path "${relNorm}". Confirm explicitly before modifying.`
    );
    process.exit(2);
  }

  // Scan proposed content for secrets, skipped/focused tests, and dangerous ops
  let addedText = "";
  if (toolName === "Write" && typeof toolInput.content === "string") {
    addedText = toolInput.content;
  } else if (toolName === "Edit" && typeof toolInput.new_string === "string") {
    addedText = toolInput.new_string;
  } else if (toolName === "MultiEdit" && Array.isArray(toolInput.edits)) {
    addedText = toolInput.edits
      .map((e) => (e && typeof e.new_string === "string" ? e.new_string : ""))
      .filter(Boolean)
      .join("\n");
  }

  if (addedText) {
    const lines = addedText.split(/\r\n|\r|\n/);
    const syntheticDiff = [
      `diff --git a/${relNorm} b/${relNorm}`,
      toolName === "Write" ? "--- /dev/null" : `--- a/${relNorm}`,
      `+++ b/${relNorm}`,
      `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map((l) => `+${l}`),
      "",
    ].join("\n");
    const result = scanDiff(syntheticDiff, DEFAULT_CONFIG);
    if (!result.passed) {
      const summary = result.findings
        .map((f) => `${f.severity.toUpperCase()} ${f.ruleId}: ${f.message}`)
        .join("; ");
      recordAudit(
        String(payload.session_id || "claude-session"),
        "DENY",
        `Content blocked: ${summary}`,
        [relNorm]
      );
      console.error(`diffguard-ai blocked ${toolName} on "${relNorm}":\n${summary}`);
      process.exit(2);
    }
  }
}

// Stop hook: scan current uncommitted diff against HEAD before letting Claude finish
if (payload.hook_event_name === "Stop") {
  const repoRoot = path.resolve(String(payload.cwd || process.cwd()));
  try {
    const diff = execFileSync("git", ["diff", "--no-color", "--no-ext-diff", "HEAD"], {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 25 * 1024 * 1024,
    });
    if (diff.trim()) {
      const result = scanDiff(diff, DEFAULT_CONFIG);
      if (!result.passed) {
        const summary = result.findings
          .map((f) => `${f.severity.toUpperCase()} ${f.ruleId} (${f.file}:${f.line}): ${f.message}`)
          .join("\n");
        recordAudit(
          String(payload.session_id || "claude-session"),
          "DENY",
          `Stop hook blocked diff with ${result.findings.length} finding(s)`,
          ["git-diff"]
        );
        console.error(
          `diffguard-ai blocked finish — fix these findings before completing:\n${summary}`
        );
        process.exit(2);
      }
    }
  } catch {
    // Not a git repo or no HEAD commit yet; allow stop
  }
}

process.exit(0);
