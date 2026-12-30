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
}

const HIGH_RISK_OPERATIONS = new Set<AuthRequest["operation"]>(["delete", "exec", "network"]);

/**
 * Command & tool authorization evaluator.
 *
 * Security invariants:
 * - Evaluates structured tool-call metadata (never executes commands).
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

    // High-risk operations require explicit human approval (never auto-approved).
    // Regex checks on shell strings are intentionally NOT relied upon as the sole boundary.
    if (HIGH_RISK_OPERATIONS.has(request.operation)) {
      if (request.humanApproved) {
        return {
          decision: "ALLOW",
          reason: `Operation "${request.operation}" explicitly approved by human reviewer.`,
          taskId: request.taskId,
          tool: request.tool,
          operation: request.operation,
          timestamp,
        };
      }
      return {
        decision: "REQUIRE_APPROVAL",
        reason: `Operation "${request.operation}" on tool "${request.tool}" requires explicit human approval.`,
        taskId: request.taskId,
        tool: request.tool,
        operation: request.operation,
        timestamp,
      };
    }

    return {
      decision: "ALLOW",
      reason: `Operation "${request.operation}" permitted under current task policy.`,
      taskId: request.taskId,
      tool: request.tool,
      operation: request.operation,
      timestamp,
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
