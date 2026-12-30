import { matchesAnyGlob, validateSafeRelativePath } from "./glob.js";

export type ScopePermission = "allow" | "deny" | "require-approval";

export interface TaskScope {
  taskId: string;
  description?: string;
  allowedPaths: string[];
  deniedPaths: string[];
  requireApprovalPaths: string[];
  createdAt: string;
  expiresAt?: string;
  revoked?: boolean;
}

export interface ScopeDecision {
  taskId: string;
  file: string;
  decision: ScopePermission;
  reason: string;
  timestamp: string;
}

/**
 * Evaluates whether a single file path is permitted under a task-specific scope.
 *
 * NOTE: This function is a deterministic policy evaluator. Calling it during
 * a post-change diff scan detects violations after the fact; execution-time
 * prevention requires calling it at the agent's tool-dispatch / filesystem
 * authorization boundary BEFORE executing the write.
 */
export function evaluateTaskScope(
  scope: TaskScope,
  filePath: string,
  now: Date = new Date()
): ScopeDecision {
  const timestamp = now.toISOString();
  const pathCheck = validateSafeRelativePath(filePath);

  if (!pathCheck.valid) {
    return {
      taskId: scope.taskId,
      file: filePath,
      decision: "deny",
      reason: `Unsafe path rejected: ${pathCheck.reason}`,
      timestamp,
    };
  }

  if (scope.revoked) {
    return {
      taskId: scope.taskId,
      file: pathCheck.normalized,
      decision: "deny",
      reason: `Task scope "${scope.taskId}" has been explicitly revoked.`,
      timestamp,
    };
  }

  if (scope.expiresAt) {
    const expiry = Date.parse(scope.expiresAt);
    if (Number.isNaN(expiry) || now.getTime() > expiry) {
      return {
        taskId: scope.taskId,
        file: pathCheck.normalized,
        decision: "deny",
        reason: `Task scope "${scope.taskId}" expired at ${scope.expiresAt}.`,
        timestamp,
      };
    }
  }

  // Precedence: explicit deny > require-approval > explicit allow > default deny (when allowlist non-empty)
  if (matchesAnyGlob(pathCheck.normalized, scope.deniedPaths)) {
    return {
      taskId: scope.taskId,
      file: pathCheck.normalized,
      decision: "deny",
      reason: `Path matches denied scope pattern for task "${scope.taskId}".`,
      timestamp,
    };
  }

  if (matchesAnyGlob(pathCheck.normalized, scope.requireApprovalPaths)) {
    return {
      taskId: scope.taskId,
      file: pathCheck.normalized,
      decision: "require-approval",
      reason: `Path requires human approval under task "${scope.taskId}".`,
      timestamp,
    };
  }

  if (scope.allowedPaths.length > 0 && !matchesAnyGlob(pathCheck.normalized, scope.allowedPaths)) {
    return {
      taskId: scope.taskId,
      file: pathCheck.normalized,
      decision: "deny",
      reason: `Path is outside allowedPaths for task "${scope.taskId}".`,
      timestamp,
    };
  }

  return {
    taskId: scope.taskId,
    file: pathCheck.normalized,
    decision: "allow",
    reason: `Path is permitted under task "${scope.taskId}".`,
    timestamp,
  };
}

/**
 * Validates a list of changed files against a task scope.
 */
export function validateFilesAgainstScope(
  scope: TaskScope,
  files: string[],
  now: Date = new Date()
): { valid: boolean; decisions: ScopeDecision[] } {
  const decisions = files.map((f) => evaluateTaskScope(scope, f, now));
  const valid = decisions.every((d) => d.decision === "allow");
  return { valid, decisions };
}

/**
 * Returns a new TaskScope marked revoked (immutable helper).
 */
export function revokeTaskScope(scope: TaskScope): TaskScope {
  return {
    ...scope,
    revoked: true,
  };
}
