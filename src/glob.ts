/**
 * Zero-dependency glob matcher and path validator supporting `*`, `**`, and `?`.
 *
 * Symlink note: diff-based scanning operates on repository-relative paths emitted
 * by Git. Callers that read files from disk (such as untracked file scanning)
 * must verify that resolved paths stay inside the repository root and avoid
 * following symlinks pointing outside the repository.
 */
export function normalizePath(filePath: string): string {
  return filePath.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
}

export function isAgentGuardConfigPath(filePath: string): boolean {
  return normalizePath(filePath).toLowerCase() === ".agent-guard.json";
}

export interface PathValidationResult {
  valid: boolean;
  normalized: string;
  reason?: string;
}

/**
 * Validates that a path is a safe, repository-relative path without null bytes,
 * traversal segments (`..`), Windows drive prefixes, or leading absolute slashes.
 */
export function validateSafeRelativePath(filePath: string): PathValidationResult {
  if (typeof filePath !== "string" || filePath.length === 0) {
    return { valid: false, normalized: "", reason: "Path must be a non-empty string." };
  }
  if (filePath.includes("\0")) {
    return { valid: false, normalized: "", reason: "Path contains a null byte." };
  }
  if (/^[a-zA-Z]:/.test(filePath) || filePath.startsWith("\\\\")) {
    return {
      valid: false,
      normalized: "",
      reason: "Windows drive or UNC absolute paths are not allowed.",
    };
  }
  if (filePath.startsWith("/") || filePath.startsWith("\\")) {
    return {
      valid: false,
      normalized: "",
      reason: "Absolute paths are not allowed.",
    };
  }

  const normalized = normalizePath(filePath);
  const segments = normalized.split("/");
  if (segments.some((seg) => seg === "..")) {
    return {
      valid: false,
      normalized,
      reason: "Directory traversal ('..') is not allowed.",
    };
  }

  return { valid: true, normalized };
}

/**
 * Validates a glob pattern to reject null bytes, empty patterns, or traversal.
 */
export function validateGlobPattern(pattern: string): { valid: boolean; reason?: string } {
  if (typeof pattern !== "string" || pattern.trim().length === 0) {
    return { valid: false, reason: "Glob pattern must be a non-empty string." };
  }
  if (pattern.includes("\0")) {
    return { valid: false, reason: "Glob pattern contains a null byte." };
  }
  const normalized = normalizePath(pattern.trim());
  if (/^[a-zA-Z]:/.test(normalized) || normalized.startsWith("/")) {
    return { valid: false, reason: "Glob pattern must be repository-relative." };
  }
  if (normalized.split("/").some((seg) => seg === "..")) {
    return { valid: false, reason: "Glob pattern must not contain '..' traversal." };
  }
  return { valid: true };
}

export function globToRegExp(
  pattern: string,
  options: { caseInsensitive?: boolean } = {}
): RegExp {
  const normalized = normalizePath(pattern.trim());
  let regex = "^";
  let i = 0;

  while (i < normalized.length) {
    const ch = normalized[i];
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        if (normalized[i + 2] === "/") {
          regex += "(?:.*/)?";
          i += 3;
        } else {
          regex += ".*";
          i += 2;
        }
      } else {
        regex += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      regex += "[^/]";
      i += 1;
    } else if (".+^${}()|[]\\".includes(ch)) {
      regex += "\\" + ch;
      i += 1;
    } else {
      regex += ch;
      i += 1;
    }
  }

  regex += "$";
  return new RegExp(regex, options.caseInsensitive ? "i" : "");
}

export function matchesAnyGlob(
  filePath: string,
  patterns: string[],
  options: { caseInsensitive?: boolean } = {}
): boolean {
  if (patterns.length === 0) return false;
  const target = normalizePath(filePath);
  return patterns.some((pattern) => globToRegExp(pattern, options).test(target));
}
