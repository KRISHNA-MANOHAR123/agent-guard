import type { DiffFile } from "./types.js";
import { normalizePath } from "./glob.js";

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

function stripDiffPrefix(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === "/dev/null") return "";
  if (trimmed.startsWith("a/") || trimmed.startsWith("b/")) {
    return normalizePath(trimmed.slice(2));
  }
  return normalizePath(trimmed);
}

/**
 * Parses a standard unified `git diff` string into structured DiffFile entries.
 */
export function parseUnifiedDiff(diffText: string): DiffFile[] {
  const files: DiffFile[] = [];
  const rawLines = diffText.split(/\r?\n/);

  let current: DiffFile | null = null;
  let oldLine = 0;
  let newLine = 0;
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
      const match = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      current = {
        path: match ? normalizePath(match[2]) : "",
        oldPath: match ? normalizePath(match[1]) : undefined,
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
        current.oldPath = normalizePath(line.slice("rename from ".length));
        continue;
      }
      if (line.startsWith("rename to ")) {
        current.status = "renamed";
        current.path = normalizePath(line.slice("rename to ".length));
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
    if (hunk) {
      oldLine = Number.parseInt(hunk[1], 10);
      newLine = Number.parseInt(hunk[2], 10);
      inHunk = true;
      continue;
    }

    if (!inHunk) continue;

    if (line.startsWith("+") && !line.startsWith("+++")) {
      current.lines.push({
        type: "add",
        content: line.slice(1),
        newLine,
      });
      current.addedLines += 1;
      newLine += 1;
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      current.lines.push({
        type: "del",
        content: line.slice(1),
        oldLine,
      });
      current.deletedLines += 1;
      oldLine += 1;
    } else if (line.startsWith(" ")) {
      current.lines.push({
        type: "context",
        content: line.slice(1),
        oldLine,
        newLine,
      });
      oldLine += 1;
      newLine += 1;
    }
  }

  pushCurrent();
  return files;
}
