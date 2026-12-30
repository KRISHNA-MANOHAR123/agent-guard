import { evaluateTaskScope, type TaskScope } from "./scope.js";

export type AuthDecision = "ALLOW" | "DENY" | "REQUIRE_APPROVAL";

export interface AuthRequest {
  tool: string;
  operation: "read" | "write" | "delete" | "exec" | "network";
  targetPath?: string;
  command?: string;
  taskId: string;
  repoRoot?: string;
  humanApproved?: boolean;
  expiresAt?: string;
}

export interface AuthResult {
  decision: AuthDecision;
  reason: string;
  taskId: string;
  tool: string;
  operation: AuthRequest["operation"];
  timestamp: string;
  failClosed?: boolean;
  shellOperators?: string[];
  segments?: string[][];
}

export interface ParsedShellCommand {
  segments: string[][];
  operators: string[];
  hasCommandSubstitution: boolean;
  unclosedQuote: boolean;
}

const VALID_OPERATIONS = new Set<AuthRequest["operation"]>([
  "read",
  "write",
  "delete",
  "exec",
  "network",
]);
const HIGH_RISK_OPERATIONS = new Set<AuthRequest["operation"]>(["delete", "exec", "network"]);

const DENIED_COMMAND_RE =
  /\brm\s+(?:-[a-zA-Z]*(?:rf|fr)[a-zA-Z]*|-[a-zA-Z]*r[a-zA-Z]*\s+-[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*\s+-[a-zA-Z]*r[a-zA-Z]*)\s+(?:\/|~|\$HOME|\*)/;
const PIPE_TO_SHELL_RE = /\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i;

const DANGEROUS_BASE_COMMANDS = new Set([
  "sudo",
  "su",
  "chmod",
  "chown",
  "rm",
  "del",
  "rmdir",
  "terraform",
  "kubectl",
]);

function commandBaseName(raw: string): string {
  const normalized = raw.replace(/\\/g, "/");
  const lastSlash = normalized.lastIndexOf("/");
  const base = (lastSlash >= 0 ? normalized.slice(lastSlash + 1) : normalized).toLowerCase();
  return base.endsWith(".exe") ? base.slice(0, -4) : base;
}

const WRAPPER_COMMANDS = new Set(["sudo", "env", "command", "nohup"]);

function normalizeRmTarget(raw: string): string {
  const unquoted = raw.replace(/^["']|["']$/g, "");
  const collapsed = unquoted.replace(/\/{2,}/g, "/");
  if (collapsed === "/") return "/";
  return collapsed.replace(/\/+$/, "");
}

function segmentDeletesRootOrHome(seg: string[]): boolean {
  if (seg.length === 0) return false;
  let idx = 0;
  // Skip leading env assignments (FOO=bar) and wrapper commands (sudo, env, command, nohup)
  while (idx < seg.length) {
    const tok = seg[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx += 1;
      continue;
    }
    const base = commandBaseName(tok);
    if (WRAPPER_COMMANDS.has(base)) {
      idx += 1;
      // Skip wrapper flags such as `sudo -u root` or `env -i`
      while (idx < seg.length && seg[idx].startsWith("-")) {
        const flag = seg[idx];
        idx += flag === "-u" || flag === "-g" ? 2 : 1;
      }
      continue;
    }
    break;
  }
  if (idx >= seg.length || commandBaseName(seg[idx]) !== "rm") return false;
  let hasRecursive = false;
  let hasForce = false;
  let hasDangerousTarget = false;
  for (let i = idx + 1; i < seg.length; i += 1) {
    const tok = seg[i];
    if (tok === "--") continue;
    if (tok === "--recursive") {
      hasRecursive = true;
    } else if (tok === "--force") {
      hasForce = true;
    } else if (/^-[a-zA-Z]+$/.test(tok)) {
      if (tok.includes("r") || tok.includes("R")) hasRecursive = true;
      if (tok.includes("f")) hasForce = true;
    } else {
      const target = normalizeRmTarget(tok);
      if (
        target === "/" ||
        target === "~" ||
        target === "$HOME" ||
        target === "${HOME}" ||
        target === "*" ||
        target === "/*" ||
        target === "~/*" ||
        target === "$HOME/*" ||
        target === "${HOME}/*"
      ) {
        hasDangerousTarget = true;
      }
    }
  }
  return hasRecursive && hasForce && hasDangerousTarget;
}

/**
 * Splits a shell command into argument segments and tracks chaining, piping,
 * redirection, backgrounding, newlines, and unclosed quotes WITHOUT executing
 * the command.
 */
export function parseShellCommand(command: string): ParsedShellCommand {
  const operators: string[] = [];
  const segments: string[][] = [];
  let currentSeg: string[] = [];
  let currentTok = "";
  let quote: "'" | '"' | null = null;
  let hasCommandSubstitution = false;

  const pushTok = (): void => {
    if (currentTok.length > 0) {
      currentSeg.push(currentTok);
      currentTok = "";
    }
  };
  const pushSeg = (): void => {
    pushTok();
    if (currentSeg.length > 0) {
      segments.push(currentSeg);
      currentSeg = [];
    }
  };

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    const next = command[i + 1];

    if (quote) {
      if (ch === "\\" && quote === '"' && next) {
        currentTok += next;
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
        continue;
      }
      if (quote === '"' && (ch === "`" || (ch === "$" && next === "("))) {
        hasCommandSubstitution = true;
      }
      currentTok += ch;
      continue;
    }

    if (ch === "\\" && next !== undefined) {
      currentTok += next;
      i += 1;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }

    if (ch === "`" || (ch === "$" && next === "(")) {
      hasCommandSubstitution = true;
      operators.push(ch === "`" ? "`" : "$(");
      currentTok += ch;
      continue;
    }

    if ((ch === "&" && next === "&") || (ch === "|" && next === "|") || (ch === ">" && next === ">")) {
      operators.push(ch + next);
      pushSeg();
      i += 1;
      continue;
    }

    if (ch === "\r" && next === "\n") {
      operators.push("\\n");
      pushSeg();
      i += 1;
      continue;
    }

    if (ch === ";" || ch === "|" || ch === "&" || ch === ">" || ch === "<" || ch === "\n" || ch === "\r") {
      operators.push(ch === "\n" || ch === "\r" ? "\\n" : ch);
      pushSeg();
      continue;
    }

    if (/\s/.test(ch)) {
      pushTok();
      continue;
    }

    currentTok += ch;
  }

  pushSeg();
  return {
    segments,
    operators,
    hasCommandSubstitution,
    unclosedQuote: quote !== null,
  };
}

/**
 * Command & tool authorization evaluator.
 *
 * Security invariants:
 * - Strictly validates all runtime input fields; invalid/incomplete requests fail closed (DENY).
 * - Evaluates structured tool-call metadata and parsed command tokens (never executes commands).
 * - Does NOT claim to provide an OS sandbox or intercept operations that bypass this evaluator.
 */
export function authorizeOperation(
  request: AuthRequest,
  scope?: TaskScope,
  now: Date = new Date()
): AuthResult {
  const timestamp = now.toISOString();

  const failClosed = (reason: string): AuthResult => ({
    decision: "DENY",
    reason,
    taskId: typeof request?.taskId === "string" && request.taskId.trim() ? request.taskId : "unknown",
    tool: typeof request?.tool === "string" && request.tool.trim() ? request.tool : "unknown",
    operation:
      request && VALID_OPERATIONS.has(request.operation) ? request.operation : "exec",
    timestamp,
    failClosed: true,
  });

  try {
    if (!request || typeof request !== "object") {
      return failClosed("Authorization request must be an object (fail-closed).");
    }
    if (typeof request.tool !== "string" || !request.tool.trim()) {
      return failClosed("Missing or invalid tool name (fail-closed).");
    }
    if (typeof request.taskId !== "string" || !request.taskId.trim()) {
      return failClosed("Missing or invalid taskId (fail-closed).");
    }
    if (typeof request.operation !== "string" || !VALID_OPERATIONS.has(request.operation)) {
      return failClosed(
        `Invalid operation "${String(request.operation)}" (fail-closed).`
      );
    }
    if (request.humanApproved !== undefined && typeof request.humanApproved !== "boolean") {
      return failClosed("humanApproved must be a boolean when provided (fail-closed).");
    }
    if (request.command !== undefined && typeof request.command !== "string") {
      return failClosed("command must be a string when provided (fail-closed).");
    }
    if (request.targetPath !== undefined && typeof request.targetPath !== "string") {
      return failClosed("targetPath must be a string when provided (fail-closed).");
    }

    const approved = request.humanApproved === true;

    if (request.expiresAt !== undefined) {
      if (typeof request.expiresAt !== "string") {
        return failClosed("expiresAt must be an ISO timestamp string (fail-closed).");
      }
      const expiry = Date.parse(request.expiresAt);
      if (Number.isNaN(expiry) || now.getTime() > expiry) {
        return {
          decision: "DENY",
          reason: `Authorization request expired or invalid timestamp: ${request.expiresAt}.`,
          taskId: request.taskId,
          tool: request.tool,
          operation: request.operation,
          timestamp,
        };
      }
    }

    // Structured path-level scope check when a targetPath is provided
    if (request.targetPath && scope) {
      const scopeRes = evaluateTaskScope(scope, request.targetPath, now);
      if (scopeRes.decision === "deny") {
        return {
          decision: "DENY",
          reason: scopeRes.reason,
          taskId: request.taskId,
          tool: request.tool,
          operation: request.operation,
          timestamp,
        };
      }
      if (scopeRes.decision === "require-approval" && !approved) {
        return {
          decision: "REQUIRE_APPROVAL",
          reason: scopeRes.reason,
          taskId: request.taskId,
          tool: request.tool,
          operation: request.operation,
          timestamp,
        };
      }
    }

    // Analyze shell command structure conservatively when present
    let parsed: ParsedShellCommand | undefined;
    if (typeof request.command === "string" && request.command.trim().length > 0) {
      const cmd = request.command.trim();
      parsed = parseShellCommand(cmd);

      if (parsed.unclosedQuote) {
        return failClosed("Malformed command: unclosed quote detected (fail-closed).");
      }

      if (
        DENIED_COMMAND_RE.test(cmd) ||
        PIPE_TO_SHELL_RE.test(cmd) ||
        parsed.segments.some((seg) => segmentDeletesRootOrHome(seg))
      ) {
        return {
          decision: "DENY",
          reason: "Destructive command or remote pipe-to-shell execution is blocked.",
          taskId: request.taskId,
          tool: request.tool,
          operation: request.operation,
          timestamp,
          shellOperators: parsed.operators,
          segments: parsed.segments,
        };
      }

      if ((parsed.hasCommandSubstitution || parsed.operators.length > 0) && !approved) {
        return {
          decision: "REQUIRE_APPROVAL",
          reason: `Command contains shell chaining, redirection, or substitution (${parsed.operators.join(", ")}); explicit human approval required.`,
          taskId: request.taskId,
          tool: request.tool,
          operation: request.operation,
          timestamp,
          shellOperators: parsed.operators,
          segments: parsed.segments,
        };
      }

      const dangerousSeg = parsed.segments.find((seg) =>
        seg.length > 0 && DANGEROUS_BASE_COMMANDS.has(commandBaseName(seg[0]))
      );
      if (!approved && dangerousSeg) {
        const baseCmd = commandBaseName(dangerousSeg[0]);
        return {
          decision: "REQUIRE_APPROVAL",
          reason: `Command "${baseCmd}" modifies system/filesystem/infra state and requires human approval.`,
          taskId: request.taskId,
          tool: request.tool,
          operation: request.operation,
          timestamp,
          shellOperators: parsed.operators,
          segments: parsed.segments,
        };
      }
    }

    // High-risk operations require explicit human approval (never auto-approved).
    if (HIGH_RISK_OPERATIONS.has(request.operation)) {
      if (approved) {
        return {
          decision: "ALLOW",
          reason: `Operation "${request.operation}" explicitly approved by human reviewer.`,
          taskId: request.taskId,
          tool: request.tool,
          operation: request.operation,
          timestamp,
          shellOperators: parsed?.operators,
          segments: parsed?.segments,
        };
      }
      return {
        decision: "REQUIRE_APPROVAL",
        reason: `Operation "${request.operation}" on tool "${request.tool}" requires explicit human approval.`,
        taskId: request.taskId,
        tool: request.tool,
        operation: request.operation,
        timestamp,
        shellOperators: parsed?.operators,
        segments: parsed?.segments,
      };
    }

    return {
      decision: "ALLOW",
      reason: `Operation "${request.operation}" permitted under current task policy.`,
      taskId: request.taskId,
      tool: request.tool,
      operation: request.operation,
      timestamp,
      shellOperators: parsed?.operators,
      segments: parsed?.segments,
    };
  } catch (err) {
    return failClosed(
      `Authorization evaluator error (fail-closed): ${err instanceof Error ? err.message : String(err)}`
    );
  }
}
