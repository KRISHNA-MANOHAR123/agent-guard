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

function failClosed(message, err) {
  const detail = err ? `: ${err?.message || String(err)}` : "";
  console.error(`diffguard-ai hook error (fail-closed) — ${message}${detail}`);
  process.exit(2);
}

process.on("uncaughtException", (err) => failClosed("uncaught exception", err));
process.on("unhandledRejection", (err) => failClosed("unhandled rejection", err));

let AuditLog, authorizeOperation, parseShellCommand, DEFAULT_CONFIG, matchesAnyGlob, normalizePath, scanDiff;
try {
  const mod = await import("../../dist/index.js");
  AuditLog = mod.AuditLog;
  authorizeOperation = mod.authorizeOperation;
  parseShellCommand = mod.parseShellCommand;
  DEFAULT_CONFIG = mod.DEFAULT_CONFIG;
  matchesAnyGlob = mod.matchesAnyGlob;
  normalizePath = mod.normalizePath;
  scanDiff = mod.scanDiff;
} catch (err) {
  failClosed("dist/index.js not built or failed to load (run `npm run build`)", err);
}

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

function resolveCanonicalPath(targetPath, depth = 0) {
  if (depth > 16) {
    throw new Error(`Too many symlink levels resolving "${targetPath}"`);
  }
  const abs = path.resolve(targetPath);
  const parts = [];
  let cursor = abs;
  while (true) {
    let stat = null;
    try {
      stat = fs.lstatSync(cursor);
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) return abs;
      parts.unshift(path.basename(cursor));
      cursor = parent;
      continue;
    }
    if (stat.isSymbolicLink()) {
      const linkTarget = fs.readlinkSync(cursor);
      const resolvedLink = path.isAbsolute(linkTarget)
        ? linkTarget
        : path.resolve(path.dirname(cursor), linkTarget);
      const joined = parts.length > 0 ? path.join(resolvedLink, ...parts) : resolvedLink;
      return resolveCanonicalPath(joined, depth + 1);
    }
    const realBase = fs.realpathSync(cursor);
    return parts.length > 0 ? path.join(realBase, ...parts) : realBase;
  }
}

function loadHookConfig(repoRoot) {
  const configPath = path.join(repoRoot, ".agent-guard.json");
  if (!fs.existsSync(configPath)) return DEFAULT_CONFIG;
  try {
    const parsed = JSON.parse(fs.readFileSync(configPath, "utf8"));
    const extraProtected = Array.isArray(parsed?.protectedPaths)
      ? parsed.protectedPaths.map(String)
      : [];
    return {
      ...DEFAULT_CONFIG,
      protectedPaths: Array.from(
        new Set([...DEFAULT_CONFIG.protectedPaths, ...extraProtected])
      ),
    };
  } catch {
    return DEFAULT_CONFIG;
  }
}

function readStdin() {
  return fs.readFileSync(0, "utf8");
}

let raw = "";
try {
  raw = readStdin().trim();
} catch (err) {
  console.error(`agent-guard hook: failed to read stdin (fail-closed): ${err?.message || err}`);
  process.exit(2);
}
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

const SAFE_BASH_COMMANDS = new Set([
  "ls", "dir", "pwd", "cat", "head", "tail", "echo", "printf", "which", "where",
  "whoami", "date", "wc", "grep", "rg", "find", "node", "npm", "npx", "pnpm",
  "yarn", "python", "python3", "pytest", "go", "cargo", "git",
]);

function isSafeRoutineCommand(command) {
  const parsed = parseShellCommand(command);
  if (parsed.unclosedQuote || parsed.hasCommandSubstitution || parsed.operators.length > 0) {
    return false;
  }
  if (parsed.segments.length !== 1 || parsed.segments[0].length === 0) {
    return false;
  }
  const seg = parsed.segments[0];
  const base = path.basename(seg[0]).toLowerCase().replace(/\.exe$/, "");
  if (!SAFE_BASH_COMMANDS.has(base)) return false;

  // Reject risky subcommands / flags even for otherwise safe tools
  const joined = command.trim();
  if (/\b(?:--no-verify|--force(?!-with-lease)|core\.hooksPath\s*=\s*\/dev\/null|HUSKY\s*=\s*0)\b/i.test(joined)) {
    return false;
  }
  if (base === "git" && /^(?:reset|clean|rebase|filter-branch)\b/i.test(seg[1] || "")) {
    return false;
  }
  if (base === "node" && seg.some((t) => t === "-e" || t === "--eval" || t === "-p")) {
    return false;
  }
  return true;
}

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
    if (isSafeRoutineCommand(toolInput.command)) {
      recordAudit(res.taskId, "ALLOW", "Routine single-segment command allowed by hook", ["Bash"]);
      process.exit(0);
    }
    recordAudit(res.taskId, "REQUIRE_APPROVAL", res.reason, ["Bash"]);
    console.error(`agent-guard requires approval for command: ${res.reason}`);
    process.exit(2);
  }
  recordAudit(res.taskId, "ALLOW", res.reason, ["Bash"]);
  process.exit(0);
}

if (
  (toolName === "Write" ||
    toolName === "Edit" ||
    toolName === "MultiEdit" ||
    toolName === "NotebookEdit") &&
  (typeof toolInput.file_path === "string" || typeof toolInput.notebook_path === "string")
) {
  const repoRoot = resolveCanonicalPath(String(payload.cwd || process.cwd()));
  const rawPath =
    typeof toolInput.file_path === "string" ? toolInput.file_path : toolInput.notebook_path;
  const resolved = path.isAbsolute(rawPath)
    ? resolveCanonicalPath(rawPath)
    : resolveCanonicalPath(path.resolve(repoRoot, rawPath));

  const rel = path.relative(repoRoot, resolved);
  const relNorm = normalizePath(rel);

  // Block path escapes outside the repository root (including via symlinks)
  if (relNorm.startsWith("../") || relNorm === ".." || path.isAbsolute(rel)) {
    console.error(
      `agent-guard blocked edit outside repository boundary: "${rawPath}".`
    );
    process.exit(2);
  }

  const hookConfig = loadHookConfig(repoRoot);
  if (matchesAnyGlob(relNorm, hookConfig.protectedPaths, { caseInsensitive: true })) {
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
  } else if (toolName === "NotebookEdit" && typeof toolInput.new_source === "string") {
    addedText = toolInput.new_source;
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
    // Never exempt dist/, build/, node_modules/, or *.min.* for proposed writes
    const result = scanDiff(syntheticDiff, { ...hookConfig, ignore: [] });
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
  const repoRoot = resolveCanonicalPath(String(payload.cwd || process.cwd()));
  const hookConfig = loadHookConfig(repoRoot);
  let hasHead = false;
  try {
    execFileSync("git", ["rev-parse", "--verify", "HEAD"], {
      cwd: repoRoot,
      stdio: "ignore",
    });
    hasHead = true;
  } catch {
    // Not a git repo or no HEAD commit yet; allow stop
  }
  if (hasHead) {
    let diff = "";
    try {
      diff = execFileSync(
        "git",
        [
          "-c",
          "diff.mnemonicPrefix=false",
          "-c",
          "diff.noprefix=false",
          "diff",
          "-a",
          "--no-textconv",
          "--no-color",
          "--no-ext-diff",
          "--src-prefix=a/",
          "--dst-prefix=b/",
          "HEAD",
        ],
        {
        cwd: repoRoot,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        maxBuffer: 25 * 1024 * 1024,
      });
    } catch (err) {
      console.error(
        `diffguard-ai Stop hook failed to inspect git diff (fail-closed): ${err?.message || err}`
      );
      process.exit(2);
    }
    if (diff.trim()) {
      const result = scanDiff(diff, hookConfig);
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
  }
}

process.exit(0);
