import type { DiffFile } from "./types.js";
import { normalizePath } from "./glob.js";

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

/**
 * Decodes Git C-style quoted paths including octal UTF-8 byte escapes
 * (e.g. `"docs/caf\303\251.md"` -> `docs/café.md`).
 */
export function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  if (!(trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2)) {
    return trimmed;
  }

  const inner = trimmed.slice(1, -1);
  const bytes: number[] = [];

  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch !== "\\") {
      bytes.push(...Buffer.from(ch, "utf8"));
      continue;
    }

    const next = inner[i + 1];
    if (!next) {
      bytes.push(92);
      break;
    }

    // Octal escape sequence (\NNN)
    if (/^[0-7]{3}/.test(inner.slice(i + 1, i + 4))) {
      const oct = inner.slice(i + 1, i + 4);
      bytes.push(Number.parseInt(oct, 8));
      i += 3;
      continue;
    }

    switch (next) {
      case "n":
        bytes.push(10);
        break;
      case "r":
        bytes.push(13);
        break;
      case "t":
        bytes.push(9);
        break;
      case "b":
        bytes.push(8);
        break;
      case "f":
        bytes.push(12);
        break;
      case "v":
        bytes.push(11);
        break;
      case "\\":
        bytes.push(92);
        break;
      case '"':
        bytes.push(34);
        break;
      default:
        bytes.push(...Buffer.from(next, "utf8"));
        break;
    }
    i += 1;
  }

  return Buffer.from(bytes).toString("utf8");
}

function stripDiffPrefix(raw: string): string {
  const unquoted = unquoteGitPath(raw);
  if (unquoted === "/dev/null") return "";
  if (unquoted.startsWith("a/") || unquoted.startsWith("b/")) {
    return normalizePath(unquoted.slice(2));
  }
  return normalizePath(unquoted);
}

/**
 * Splits a `diff --git ...` header line into old/new paths, handling both
 * unquoted and C-style quoted paths with spaces.
 */
function parseDiffGitHeader(line: string): { oldPath?: string; newPath?: string } {
  const rest = line.slice("diff --git ".length).trim();
  const parts: string[] = [];
  let i = 0;

  while (i < rest.length && parts.length < 2) {
    while (i < rest.length && rest[i] === " ") i += 1;
    if (i >= rest.length) break;

    if (rest[i] === '"') {
      let j = i + 1;
      while (j < rest.length) {
        if (rest[j] === "\\") {
          j += 2;
          continue;
        }
        if (rest[j] === '"') {
          j += 1;
          break;
        }
        j += 1;
      }
      parts.push(rest.slice(i, j));
      i = j;
    } else {
      let j = i;
      while (j < rest.length && rest[j] !== " ") j += 1;
      parts.push(rest.slice(i, j));
      i = j;
    }
  }

  if (parts.length === 2) {
    return {
      oldPath: stripDiffPrefix(parts[0]),
      newPath: stripDiffPrefix(parts[1]),
    };
  }

  const fallback = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
  if (fallback) {
    return {
      oldPath: normalizePath(fallback[1]),
      newPath: normalizePath(fallback[2]),
    };
  }

  return {};
}

export interface StrictDiffParseResult {
  files: DiffFile[];
  error?: string;
}

/**
 * Parses unified `git diff` text and reports an error if non-empty input
 * contains no recognizable `diff --git` headers (preventing silent clean passes
 * on malformed patches).
 */
export function parseUnifiedDiffStrict(diffText: string): StrictDiffParseResult {
  const trimmed = diffText.trim();
  if (trimmed.length === 0) {
    return { files: [] };
  }

  const files = parseUnifiedDiff(diffText);
  if (files.length === 0) {
    return {
      files: [],
      error: "Malformed or unrecognized diff input: no 'diff --git' headers found.",
    };
  }

  return { files };
}

/**
 * Parses a standard unified `git diff` string into structured DiffFile entries.
 * Handles CRLF/CR line endings, quoted/Unicode filenames, renames, deletions,
 * and binary file markers.
 */
export function parseUnifiedDiff(diffText: string): DiffFile[] {
  const files: DiffFile[] = [];
  const rawLines = diffText.split(/\r\n|\r|\n/);

  let current: DiffFile | null = null;
  let oldLine = 0;
  let newLine = 0;
  let oldRemaining = 0;
  let newRemaining = 0;
  let inHunk = false;

  const pushCurrent = (): void => {
    if (current) {
      files.push(current);
      current = null;
    }
  };

  for (const line of rawLines) {
    if (line.startsWith("diff --git ")) {
      pushCurrent();
      inHunk = false;
      oldRemaining = 0;
      newRemaining = 0;
      const parsedHeader = parseDiffGitHeader(line);
      current = {
        path: parsedHeader.newPath ?? "",
        oldPath: parsedHeader.oldPath,
        status: "modified",
        isBinary: false,
        addedLines: 0,
        deletedLines: 0,
        lines: [],
      };
      continue;
    }

    if (!current) continue;

    if (!inHunk) {
      if (line.startsWith("new file mode ")) {
        current.status = "added";
        continue;
      }
      if (line.startsWith("deleted file mode ")) {
        current.status = "deleted";
        continue;
      }
      if (line.startsWith("rename from ")) {
        current.status = "renamed";
        current.oldPath = normalizePath(unquoteGitPath(line.slice("rename from ".length)));
        continue;
      }
      if (line.startsWith("rename to ")) {
        current.status = "renamed";
        current.path = normalizePath(unquoteGitPath(line.slice("rename to ".length)));
        continue;
      }
      if (line.startsWith("Binary files ") || line.startsWith("GIT binary patch")) {
        current.isBinary = true;
        continue;
      }
      if (line.startsWith("--- ")) {
        const p = stripDiffPrefix(line.slice(4));
        if (p) current.oldPath = p;
        continue;
      }
      if (line.startsWith("+++ ")) {
        const p = stripDiffPrefix(line.slice(4));
        if (p) current.path = p;
        continue;
      }
    }

    const hunk = HUNK_HEADER_RE.exec(line);
    if (hunk && (!inHunk || (oldRemaining <= 0 && newRemaining <= 0))) {
      oldLine = Number.parseInt(hunk[1], 10);
      oldRemaining = hunk[2] !== undefined ? Number.parseInt(hunk[2], 10) : 1;
      newLine = Number.parseInt(hunk[3], 10);
      newRemaining = hunk[4] !== undefined ? Number.parseInt(hunk[4], 10) : 1;
      inHunk = true;
      continue;
    }

    if (!inHunk) continue;

    if (line.startsWith("+") && newRemaining > 0) {
      current.lines.push({
        type: "add",
        content: line.slice(1),
        newLine,
      });
      current.addedLines += 1;
      newLine += 1;
      newRemaining -= 1;
    } else if (line.startsWith("-") && oldRemaining > 0) {
      current.lines.push({
        type: "del",
        content: line.slice(1),
        oldLine,
      });
      current.deletedLines += 1;
      oldLine += 1;
      oldRemaining -= 1;
    } else if (line.startsWith(" ") && (oldRemaining > 0 || newRemaining > 0)) {
      current.lines.push({
        type: "context",
        content: line.slice(1),
        oldLine,
        newLine,
      });
      oldLine += 1;
      newLine += 1;
      if (oldRemaining > 0) oldRemaining -= 1;
      if (newRemaining > 0) newRemaining -= 1;
    }

    if (oldRemaining <= 0 && newRemaining <= 0) {
      inHunk = false;
    }
  }

  pushCurrent();
  return files;
}
