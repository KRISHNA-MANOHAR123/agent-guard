import type { ScanResult, Severity } from "./types.js";

const COLORS = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  magenta: "\x1b[35m",
};

// Strip C0/C1 control characters (including ANSI escape sequences) to prevent
// terminal log injection / output spoofing via crafted filenames or snippets.
const CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;

function sanitizeTerminal(text: string): string {
  return text.replace(CONTROL_CHARS_RE, "").replace(/\r\n|\r|\n/g, " ");
}

function colorize(text: string, code: string, useColor: boolean): string {
  return useColor ? `${code}${text}${COLORS.reset}` : text;
}

function severityLabel(severity: Severity, useColor: boolean): string {
  const padded = severity.toUpperCase().padEnd(8);
  switch (severity) {
    case "critical":
      return colorize(padded, `${COLORS.bold}${COLORS.red}`, useColor);
    case "high":
      return colorize(padded, COLORS.red, useColor);
    case "medium":
      return colorize(padded, COLORS.yellow, useColor);
    case "low":
      return colorize(padded, COLORS.cyan, useColor);
  }
}

export function formatHuman(result: ScanResult, useColor: boolean): string {
  const lines: string[] = [];
  const { summary, findings, passed, failOn, suppressions, risk } = result;

  if (findings.length === 0) {
    lines.push(
      colorize("PASS", `${COLORS.bold}${COLORS.green}`, useColor) +
        `  diffguard-ai scanned ${summary.filesScanned} file(s) ` +
        `(+${summary.addedLines}/-${summary.deletedLines}) — no findings.`
    );
    if (summary.filesScanned > 0 && summary.addedLines === 0 && summary.deletedLines === 0) {
      lines.push(
        colorize(
          `NOTE  ${summary.filesScanned} file(s) changed, 0 lines scanned (verify no binary/empty/mode-only diff was skipped).`,
          COLORS.yellow,
          useColor
        )
      );
    }
    if (suppressions && suppressions.length > 0) {
      lines.push(
        colorize(
          `NOTE  ${suppressions.length} inline suppression(s) active:`,
          COLORS.yellow,
          useColor
        )
      );
      for (const s of suppressions) {
        lines.push(
          `      ${sanitizeTerminal(s.ruleId)} at ${sanitizeTerminal(s.file)}:${s.line} — reason: ${sanitizeTerminal(s.reason)}`
        );
      }
    }
    return lines.join("\n");
  }

  for (const f of findings) {
    const loc = `${sanitizeTerminal(f.file)}:${f.line}`;
    lines.push(
      `${severityLabel(f.severity, useColor)} ${colorize(sanitizeTerminal(f.ruleId), COLORS.magenta, useColor)}  ${colorize(loc, COLORS.bold, useColor)}`
    );
    lines.push(`         ${sanitizeTerminal(f.message)}`);
    if (f.snippet) {
      lines.push(`         ${colorize("> " + sanitizeTerminal(f.snippet), COLORS.dim, useColor)}`);
    }
    lines.push(`         ${colorize("Fix: " + sanitizeTerminal(f.suggestion), COLORS.dim, useColor)}`);
    lines.push("");
  }

  if (suppressions && suppressions.length > 0) {
    lines.push(
      colorize(
        `NOTE  ${suppressions.length} inline suppression(s) active:`,
        COLORS.yellow,
        useColor
      )
    );
    for (const s of suppressions) {
      lines.push(
        `      ${sanitizeTerminal(s.ruleId)} at ${sanitizeTerminal(s.file)}:${s.line} — reason: ${sanitizeTerminal(s.reason)}`
      );
    }
    lines.push("");
  }

  const statusText = passed
    ? colorize("PASS", `${COLORS.bold}${COLORS.green}`, useColor)
    : colorize("FAIL", `${COLORS.bold}${COLORS.red}`, useColor);

  const counts = [
    `${summary.bySeverity.critical} critical`,
    `${summary.bySeverity.high} high`,
    `${summary.bySeverity.medium} medium`,
    `${summary.bySeverity.low} low`,
  ].join(", ");

  const riskText = risk ? ` | risk: ${risk.score}/${risk.maxScore} (${risk.level})` : "";

  lines.push(
    `${statusText}  ${summary.totalFindings} finding(s) across ${summary.filesScanned} file(s) ` +
      `(+${summary.addedLines}/-${summary.deletedLines}) [${counts}] (fail-on: ${failOn})${riskText}`
  );

  if (passed && risk && (risk.level === "critical" || risk.level === "high")) {
    lines.push(
      colorize(
        `WARN  Scan passed under fail-on="${failOn}", but overall risk is ${risk.level.toUpperCase()} (${risk.score}/${risk.maxScore}).`,
        COLORS.yellow,
        useColor
      )
    );
  }

  return lines.join("\n");
}

export function formatJson(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}
