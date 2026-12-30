/**
 * Zero-dependency glob matcher supporting `*`, `**`, and `?`.
 */
export function normalizePath(filePath: string): string {
  return filePath.replace(/\\/g, "/").replace(/^\.\//, "");
}

export function globToRegExp(pattern: string): RegExp {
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
  return new RegExp(regex);
}

export function matchesAnyGlob(filePath: string, patterns: string[]): boolean {
  if (patterns.length === 0) return false;
  const target = normalizePath(filePath);
  return patterns.some((pattern) => globToRegExp(pattern).test(target));
}
