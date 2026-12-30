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
}

const HIGH_RISK_OPERATIONS = new Set<AuthRequest["operation"]>(["delete", "exec", "network"]);

const DENIED_COMMAND_RE =
  /\brm\s+(?:-[a-zA-Z]*(?:rf|fr)[a-zA-Z]*|-[a-zA-Z]*r[a-zA-Z]*\s+-[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*\s+-[a-zA-Z]*r[a-zA-Z]*)\s+(?:\/|~|\$HOME|\*)/;
const PIPE_TO_SHELL_RE = /\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i;

/**
 * Splits a shell command into argument segments and tracks chaining/piping
 * operators conservatively WITHOUT executing the command.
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

    if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
      operators.push(ch + next);
      pushSeg();
      i += 1;
      continue;
    }

    if (ch === ";" || ch === "|" || ch === "\n") {
      operators.push(ch === "\n" ? "\\n" : ch);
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
  return { segments, operators, hasCommandSubstitution };
}

/**
 * Command & tool authorization evaluator.
 *
 * Security invariants:
 * - Evaluates structured tool-call metadata and parsed command tokens (never executes commands).
 * - Fails closed (DENY) when evaluation throws or mandatory context is missing.
 * - Does NOT claim to provide an OS sandbox or intercept operations that bypass
 *   this evaluator.
 */
export function authorizeOperation(
  request: AuthRequest,
  scope?: TaskScope,
  now: Date = new Date()
): AuthResult {
  const timestamp = now.toISOString();

  try {
    if (!request || typeof request.tool !== "string" || !request.tool.trim()) {
      return {
        decision: "DENY",
        reason: "Missing required tool name (fail-closed).",
        taskId: request?.taskId ?? "unknown",
        tool: request?.tool ?? "unknown",
        operation: request?.operation ?? "exec",
        timestamp,
        failClosed: true,
      };
    }

    if (request.expiresAt) {
      const expiry = Date.parse(request.expiresAt);
      if (Number.isNaN(expiry) || now.getTime() > expiry) {
        return {
          decision: "DENY",
          reason: `Authorization request expired at ${request.expiresAt}.`,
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
      if (scopeRes.decision === "require-approval" && !request.humanApproved) {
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

      if (DENIED_COMMAND_RE.test(cmd) || PIPE_TO_SHELL_RE.test(cmd)) {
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

      if (
        (parsed.hasCommandSubstitution || parsed.operators.length > 0) &&
        !request.humanApproved
      ) {
        return {
          decision: "REQUIRE_APPROVAL",
          reason: `Command contains shell chaining or substitution (${parsed.operators.join(", ")}); explicit human approval required.`,
          taskId: request.taskId,
          tool: request.tool,
          operation: request.operation,
          timestamp,
          shellOperators: parsed.operators,
          segments: parsed.segments,
        };
      }

      const firstArg = parsed.segments[0]?.[0]?.toLowerCase() ?? "";
      if (
        !request.humanApproved &&
        ["sudo", "su", "chmod", "chown", "rm", "del", "rmdir", "terraform", "kubectl"].includes(
          firstArg
        )
      ) {
        return {
          decision: "REQUIRE_APPROVAL",
          reason: `Command "${firstArg}" modifies system/filesystem/infra state and requires human approval.`,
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
      if (request.humanApproved) {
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
    return {
      decision: "DENY",
      reason: `Authorization evaluator error (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
      taskId: request?.taskId ?? "unknown",
      tool: request?.tool ?? "unknown",
      operation: request?.operation ?? "exec",
      timestamp,
      failClosed: true,
    };
  }
}
