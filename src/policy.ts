import { validateGlobPattern } from "./glob.js";
import type { AgentGuardConfig, EnforcementAction, FailThreshold } from "./types.js";

export interface PolicyRuleConfig {
  id: string;
  pattern: string;
  severity: "critical" | "high" | "medium" | "low";
  category: "secret" | "test-integrity" | "dangerous" | "debug" | "error-handling" | "scope";
  message: string;
  suggestion?: string;
}

export interface PolicyV1 {
  version: 1;
  profile?: "strict" | "balanced" | "minimal";
  policies?: {
    protectedPaths?: string[];
    allowedPaths?: string[];
    requireApproval?: string[];
  };
  enforcement?: {
    secrets?: EnforcementAction;
    protectedPaths?: EnforcementAction;
    dependencyChanges?: EnforcementAction;
    testIntegrity?: EnforcementAction;
  };
  limits?: {
    maxFiles?: number;
    maxLines?: number;
  };
  ignore?: string[];
  disabledRules?: string[];
  customRules?: PolicyRuleConfig[];
}

export interface PolicyValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  normalized?: PolicyV1;
}

const VALID_ACTIONS = new Set<EnforcementAction>([
  "block",
  "approval",
  "review",
  "warn",
  "allow",
]);

const VALID_PROFILES = new Set(["strict", "balanced", "minimal"]);
const VALID_SEVERITIES = new Set(["critical", "high", "medium", "low"]);
const VALID_CATEGORIES = new Set([
  "secret",
  "test-integrity",
  "dangerous",
  "debug",
  "error-handling",
  "scope",
]);

const MAX_CUSTOM_RULE_PATTERN_LENGTH = 256;
// Conservative heuristic to reject nested quantifiers that can trigger ReDoS
// (e.g. `(a+)+`, `(a*)*`, `(.+)+`, `(?:[a-z]+)+`).
const REDOS_NESTED_QUANTIFIER_RE = /\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,)/;

export const POLICY_PROFILES: Record<"strict" | "balanced" | "minimal", Partial<PolicyV1>> = {
  strict: {
    enforcement: {
      secrets: "block",
      protectedPaths: "block",
      dependencyChanges: "approval",
      testIntegrity: "block",
    },
    limits: { maxFiles: 15, maxLines: 500 },
  },
  balanced: {
    enforcement: {
      secrets: "block",
      protectedPaths: "block",
      dependencyChanges: "approval",
      testIntegrity: "review",
    },
    limits: { maxFiles: 25, maxLines: 800 },
  },
  minimal: {
    enforcement: {
      secrets: "block",
      protectedPaths: "review",
      dependencyChanges: "warn",
      testIntegrity: "review",
    },
    limits: { maxFiles: 50, maxLines: 2000 },
  },
};

/**
 * Validates a policy-as-code v1 document strictly without executing any code.
 */
export function validatePolicy(input: unknown): PolicyValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    return { valid: false, errors: ["Policy must be a JSON object."], warnings };
  }

  const obj = input as Record<string, unknown>;
  if (obj.version !== 1) {
    errors.push(`Unsupported policy version: ${String(obj.version)}. Expected 1.`);
  }

  if (obj.profile !== undefined) {
    if (typeof obj.profile !== "string" || !VALID_PROFILES.has(obj.profile)) {
      errors.push(`Invalid profile "${String(obj.profile)}". Expected: strict, balanced, minimal.`);
    }
  }

  const checkGlobArray = (arr: unknown, field: string): void => {
    if (arr === undefined) return;
    if (!Array.isArray(arr)) {
      errors.push(`${field} must be an array of glob strings.`);
      return;
    }
    for (const item of arr) {
      if (typeof item !== "string") {
        errors.push(`${field} entries must be strings.`);
        continue;
      }
      const res = validateGlobPattern(item);
      if (!res.valid) {
        errors.push(`${field} contains invalid glob "${item}": ${res.reason}`);
      }
    }
  };

  if (obj.policies !== undefined) {
    if (typeof obj.policies !== "object" || obj.policies === null || Array.isArray(obj.policies)) {
      errors.push("policies must be an object.");
    } else {
      const p = obj.policies as Record<string, unknown>;
      checkGlobArray(p.protectedPaths, "policies.protectedPaths");
      checkGlobArray(p.allowedPaths, "policies.allowedPaths");
      checkGlobArray(p.requireApproval, "policies.requireApproval");
    }
  }

  checkGlobArray(obj.ignore, "ignore");

  if (obj.enforcement !== undefined) {
    if (
      typeof obj.enforcement !== "object" ||
      obj.enforcement === null ||
      Array.isArray(obj.enforcement)
    ) {
      errors.push("enforcement must be an object.");
    } else {
      const e = obj.enforcement as Record<string, unknown>;
      for (const key of ["secrets", "protectedPaths", "dependencyChanges", "testIntegrity"]) {
        const val = e[key];
        if (val !== undefined && (typeof val !== "string" || !VALID_ACTIONS.has(val as EnforcementAction))) {
          errors.push(
            `enforcement.${key} has invalid value "${String(val)}". Expected: block, approval, review, warn, allow.`
          );
        }
      }
      if (e.secrets && e.secrets !== "block") {
        warnings.push("Weakening enforcement.secrets below 'block' is strongly discouraged.");
      }
    }
  }

  if (obj.limits !== undefined) {
    if (typeof obj.limits !== "object" || obj.limits === null || Array.isArray(obj.limits)) {
      errors.push("limits must be an object.");
    } else {
      const l = obj.limits as Record<string, unknown>;
      if (l.maxFiles !== undefined && (typeof l.maxFiles !== "number" || !Number.isFinite(l.maxFiles) || l.maxFiles <= 0)) {
        errors.push("limits.maxFiles must be a positive number.");
      }
      if (l.maxLines !== undefined && (typeof l.maxLines !== "number" || !Number.isFinite(l.maxLines) || l.maxLines <= 0)) {
        errors.push("limits.maxLines must be a positive number.");
      }
    }
  }

  if (obj.customRules !== undefined) {
    if (!Array.isArray(obj.customRules)) {
      errors.push("customRules must be an array.");
    } else {
      for (const rule of obj.customRules) {
        if (typeof rule !== "object" || rule === null) {
          errors.push("Each customRule must be an object.");
          continue;
        }
        const r = rule as Record<string, unknown>;
        if (typeof r.id !== "string" || !r.id.trim()) {
          errors.push("customRule.id must be a non-empty string.");
        }
        if (typeof r.pattern !== "string" || !r.pattern.trim()) {
          errors.push(`customRule "${String(r.id)}" pattern must be a non-empty string.`);
        } else if (r.pattern.length > MAX_CUSTOM_RULE_PATTERN_LENGTH) {
          errors.push(
            `customRule "${String(r.id)}" pattern exceeds maximum length of ${MAX_CUSTOM_RULE_PATTERN_LENGTH} characters.`
          );
        } else if (REDOS_NESTED_QUANTIFIER_RE.test(r.pattern)) {
          errors.push(
            `customRule "${String(r.id)}" pattern contains nested quantifiers (potential ReDoS).`
          );
        } else {
          try {
            // Validate regex compiles safely (no execution of arbitrary JS code)
            new RegExp(r.pattern);
          } catch (err) {
            errors.push(
              `customRule "${String(r.id)}" has invalid regex: ${err instanceof Error ? err.message : String(err)}`
            );
          }
        }
        if (typeof r.severity !== "string" || !VALID_SEVERITIES.has(r.severity)) {
          errors.push(`customRule "${String(r.id)}" has invalid severity.`);
        }
        if (typeof r.category !== "string" || !VALID_CATEGORIES.has(r.category)) {
          errors.push(`customRule "${String(r.id)}" has invalid category.`);
        }
        if (typeof r.message !== "string" || !r.message.trim()) {
          errors.push(`customRule "${String(r.id)}" must include a message.`);
        }
      }
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors, warnings };
  }

  return {
    valid: true,
    errors: [],
    warnings,
    normalized: obj as unknown as PolicyV1,
  };
}

/**
 * Migrates a legacy v0 flat `.agent-guard.json` config into a PolicyV1 object.
 */
export function migrateLegacyConfig(legacy: AgentGuardConfig): PolicyV1 {
  return {
    version: 1,
    profile: legacy.failOn === "critical" ? "minimal" : legacy.failOn === "low" ? "strict" : "balanced",
    policies: {
      protectedPaths: [...legacy.protectedPaths],
      allowedPaths: [...legacy.allow],
      requireApproval: ["package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"],
    },
    enforcement: {
      secrets: "block",
      protectedPaths: "block",
      dependencyChanges: "approval",
      testIntegrity: "review",
    },
    limits: {
      maxFiles: legacy.maxFiles,
      maxLines: legacy.maxLines,
    },
    ignore: [...legacy.ignore],
    disabledRules: [...legacy.disabledRules],
  };
}

/**
 * Deterministic policy precedence helper: converts a PolicyV1 to AgentGuardConfig.
 * Explicit policy fields override profile defaults.
 */
export function policyToConfig(policy: PolicyV1, base: AgentGuardConfig): AgentGuardConfig {
  const profileDefaults = policy.profile ? POLICY_PROFILES[policy.profile] : {};
  const failOn: FailThreshold = base.failOn;
  return {
    failOn,
    maxFiles: policy.limits?.maxFiles ?? profileDefaults.limits?.maxFiles ?? base.maxFiles,
    maxLines: policy.limits?.maxLines ?? profileDefaults.limits?.maxLines ?? base.maxLines,
    allow: policy.policies?.allowedPaths ? [...policy.policies.allowedPaths] : [...base.allow],
    ignore: policy.ignore ? [...policy.ignore] : [...base.ignore],
    protectedPaths: policy.policies?.protectedPaths
      ? [...policy.policies.protectedPaths]
      : [...base.protectedPaths],
    disabledRules: policy.disabledRules ? [...policy.disabledRules] : [...base.disabledRules],
  };
}
