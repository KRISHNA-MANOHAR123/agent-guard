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
    if (suppressions && suppressions.length > 0) {
      lines.push(
        colorize(
          `NOTE  ${suppressions.length} inline suppression(s) active:`,
          COLORS.yellow,
          useColor
        )
      );
      for (const s of suppressions) {
        lines.push(`      ${s.ruleId} at ${s.file}:${s.line} — reason: ${s.reason}`);
      }
    }
    return lines.join("\n");
  }

  for (const f of findings) {
    const loc = `${f.file}:${f.line}`;
    lines.push(
      `${severityLabel(f.severity, useColor)} ${colorize(f.ruleId, COLORS.magenta, useColor)}  ${colorize(loc, COLORS.bold, useColor)}`
    );
    lines.push(`         ${f.message}`);
    if (f.snippet) {
      lines.push(`         ${colorize("> " + f.snippet, COLORS.dim, useColor)}`);
    }
    lines.push(`         ${colorize("Fix: " + f.suggestion, COLORS.dim, useColor)}`);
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
      lines.push(`      ${s.ruleId} at ${s.file}:${s.line} — reason: ${s.reason}`);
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

  return lines.join("\n");
}

export function formatJson(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}
