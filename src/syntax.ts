/**
 * Zero-dependency syntax-aware JS/TS scanner helpers.
 *
 * Strips comments and normalizes whitespace/bracket access so that:
 * - Obfuscated calls like `test["skip"]()`, `it['only']()`, or multiline
 *   `test\n  .skip("x", fn)` are detected deterministically.
 * - Harmless mentions inside `// comments` or `/* block comments *\/` can be
 *   distinguished from executable code.
 */

export interface SyntaxFinding {
  ruleId: string;
  severity: "high" | "critical";
  category: "test-integrity" | "dangerous";
  line: number;
  message: string;
  suggestion: string;
  snippet: string;
}

const JS_TS_EXT_RE = /\.[cm]?[jt]sx?$/i;

export function isJsTsFile(filePath: string): boolean {
  return JS_TS_EXT_RE.test(filePath);
}

/**
 * Strips JS/TS `//` and `/* *\/` comments while preserving string literals
 * and newline count (so line numbers stay accurate).
 */
export function stripJsComments(source: string): string {
  let out = "";
  let i = 0;
  const n = source.length;

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    // Single-line comment
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }

    // Block comment (preserve newlines)
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n";
        i += 1;
      }
      i += 2;
      continue;
    }

    // String / template literal
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < n) {
        const c = source[i];
        out += c;
        if (c === "\\") {
          if (i + 1 < n) {
            out += source[i + 1];
            i += 2;
            continue;
          }
        } else if (c === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Scans added lines of a JS/TS file with comment stripping and multi-line /
 * bracket-notation normalization to catch evasion patterns that single-line
 * regexes miss.
 */
export function scanJsTsAddedCode(
  filePath: string,
  addedLines: Array<{ line: number; text: string }>
): SyntaxFinding[] {
  if (!isJsTsFile(filePath) || addedLines.length === 0) return [];

  const joined = addedLines.map((l) => l.text).join("\n");
  const codeOnly = stripJsComments(joined);
  const findings: SyntaxFinding[] = [];
  const seen = new Set<string>();

  const lineOfOffset = (offset: number): number => {
    let idx = 0;
    for (let i = 0; i < offset && i < codeOnly.length; i += 1) {
      if (codeOnly[i] === "\n") idx += 1;
    }
    return addedLines[Math.min(idx, addedLines.length - 1)]?.line ?? 1;
  };

  const pushUnique = (
    ruleId: string,
    severity: "high" | "critical",
    category: "test-integrity" | "dangerous",
    offset: number,
    message: string,
    suggestion: string,
    snippet: string
  ) => {
    const line = lineOfOffset(offset);
    const key = `${ruleId}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      ruleId,
      severity,
      category,
      line,
      message,
      suggestion,
      snippet: snippet.replace(/\s+/g, " ").trim().slice(0, 140),
    });
  };

  // 1. Bracket-notation evasion: test["skip"](...), it['only'](...), describe[`skip`](...)
  const bracketSkipRe = /\b(?:it|test|describe)\s*\[\s*["'`](skip|todo|only)["'`]\s*\]\s*\(/g;
  for (const m of codeOnly.matchAll(bracketSkipRe)) {
    const kind = m[1];
    pushUnique(
      kind === "only" ? "test/js-only" : "test/js-skip",
      "high",
      "test-integrity",
      m.index ?? 0,
      kind === "only"
        ? "Bracket-notation exclusive test (`['only']`) silences other tests."
        : `Bracket-notation skipped test (\`['${kind}']\`) detected.`,
      "Use standard enabled tests without skipping or isolating.",
      m[0]
    );
  }

  // 2. Multi-line dot access: test\n  .skip(  or  it\n  .only(
  const multilineSkipRe = /\b(?:it|test|describe)\s*\n\s*\.\s*(skip|todo|only)\s*\(/g;
  for (const m of codeOnly.matchAll(multilineSkipRe)) {
    const kind = m[1];
    pushUnique(
      kind === "only" ? "test/js-only" : "test/js-skip",
      "high",
      "test-integrity",
      m.index ?? 0,
      kind === "only"
        ? "Multi-line exclusive test (`.only`) silences other tests."
        : `Multi-line skipped test (\`.${kind}\`) detected.`,
      "Fix the underlying issue instead of disabling the test.",
      m[0]
    );
  }

  // 3. Literal self-comparison tautologies: expect(1).toBe(1), assert.strictEqual(1, 1)
  const selfAssertRe =
    /\bexpect\s*\(\s*(\d+|"[^"]*"|'[^']*'|true|false)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)|\bassert\.(?:equal|strictEqual|deepEqual|deepStrictEqual)\s*\(\s*(\d+|"[^"]*"|'[^']*'|true|false)\s*,\s*\2\s*\)/g;
  for (const m of codeOnly.matchAll(selfAssertRe)) {
    pushUnique(
      "test/weak-assertion",
      "high",
      "test-integrity",
      m.index ?? 0,
      "Tautological self-comparison assertion always passes.",
      "Assert real program output rather than comparing a literal to itself.",
      m[0]
    );
  }

  return findings;
}
