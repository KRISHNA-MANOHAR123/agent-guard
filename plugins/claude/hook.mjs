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
import {
  AuditLog,
  authorizeOperation,
  DEFAULT_CONFIG,
  matchesAnyGlob,
  normalizePath,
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
    console.error(
      `agent-guard blocked edit to protected path "${relNorm}". Confirm explicitly before modifying.`
    );
    process.exit(2);
  }
}

process.exit(0);
