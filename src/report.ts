import type { ScanResult, Severity } from "./types.js";

function escapeHtml(text: string): string {
  return text
    .replace(CONTROL_CHARS_RE, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;

function escapeMarkdownCell(text: string): string {
  return text
    .replace(CONTROL_CHARS_RE, "")
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/`/g, "\\`")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\|/g, "\\|");
}

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function formatMarkdown(result: ScanResult): string {
  const lines: string[] = [];
  lines.push(`# Agent Guard Scan Report`);
  lines.push("");
  lines.push(`- **Status:** ${result.passed ? "PASS" : "FAIL"}`);
  lines.push(`- **Fail threshold:** \`${result.failOn}\``);
  lines.push(`- **Files scanned:** ${result.summary.filesScanned} (+${result.summary.addedLines}/-${result.summary.deletedLines})`);
  lines.push(`- **Findings:** ${result.summary.totalFindings}`);
  if (result.risk) {
    lines.push(`- **Risk:** ${result.risk.score}/${result.risk.maxScore} (${result.risk.level})`);
  }
  lines.push("");

  if (result.findings.length > 0) {
    lines.push("| Severity | Rule | Location | Message |");
    lines.push("|---|---|---|---|");
    for (const f of result.findings) {
      lines.push(
        `| ${escapeMarkdownCell(f.severity.toUpperCase())} | \`${escapeMarkdownCell(f.ruleId)}\` | \`${escapeMarkdownCell(f.file)}:${f.line}\` | ${escapeMarkdownCell(f.message)} |`
      );
    }
    lines.push("");
  }

  if (result.suppressions && result.suppressions.length > 0) {
    lines.push("## Inline Suppressions");
    lines.push("");
    for (const s of result.suppressions) {
      lines.push(
        `- \`${escapeMarkdownCell(s.ruleId)}\` at \`${escapeMarkdownCell(s.file)}:${s.line}\` — ${escapeMarkdownCell(s.reason)}`
      );
    }
    lines.push("");
  }

  return lines.join("\n");
}

export function formatHtml(result: ScanResult): string {
  const rows = result.findings
    .map(
      (f) => `<tr>
<td>${escapeHtml(f.severity.toUpperCase())}</td>
<td><code>${escapeHtml(f.ruleId)}</code></td>
<td><code>${escapeHtml(f.file)}:${f.line}</code></td>
<td>${escapeHtml(f.message)}${f.snippet ? `<br><pre>${escapeHtml(f.snippet)}</pre>` : ""}</td>
<td>${escapeHtml(f.suggestion)}</td>
</tr>`
    )
    .join("\n");

  const suppressionList =
    result.suppressions && result.suppressions.length > 0
      ? `<h2>Inline Suppressions</h2><ul>${result.suppressions
          .map(
            (s) =>
              `<li><code>${escapeHtml(s.ruleId)}</code> at <code>${escapeHtml(s.file)}:${s.line}</code> — ${escapeHtml(s.reason)}</li>`
          )
          .join("")}</ul>`
      : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Agent Guard Scan Report</title>
<style>
body { font-family: system-ui, sans-serif; margin: 2rem; color: #111; }
table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
th, td { border: 1px solid #ccc; padding: 0.5rem; text-align: left; vertical-align: top; }
pre { margin: 0.25rem 0 0; font-size: 0.85em; background: #f4f4f4; padding: 0.25rem 0.5rem; }
</style>
</head>
<body>
<h1>Agent Guard Scan Report</h1>
<p><strong>Status:</strong> ${result.passed ? "PASS" : "FAIL"} | <strong>Files:</strong> ${result.summary.filesScanned} | <strong>Findings:</strong> ${result.summary.totalFindings}${result.risk ? ` | <strong>Risk:</strong> ${escapeHtml(String(result.risk.score))}/${result.risk.maxScore} (${escapeHtml(result.risk.level)})` : ""}</p>
${result.findings.length > 0 ? `<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Message</th><th>Fix</th></tr></thead><tbody>${rows}</tbody></table>` : "<p>No findings detected.</p>"}
${suppressionList}
</body>
</html>
`;
}

/**
 * Formats scan results as SARIF 2.1.0 for GitHub Code Scanning uploads.
 */
export function formatSarif(result: ScanResult, version = "2.0.0"): string {
  const uniqueRules = new Map<string, { id: string; shortDescription: { text: string }; help: { text: string } }>();
  for (const f of result.findings) {
    if (!uniqueRules.has(f.ruleId)) {
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.message },
        help: { text: f.suggestion },
      });
    }
  }

  const sarif = {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "diffguard-ai",
            version,
            informationUri: "https://github.com/KRISHNA-MANOHAR123/diffguard-ai",
            rules: Array.from(uniqueRules.values()),
          },
        },
        properties: {
          suppressions: result.suppressions ?? [],
          risk: result.risk ?? null,
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: `${f.message}${f.snippet ? ` (${f.snippet})` : ""}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.file
                    .replace(/\\/g, "/")
                    .split("/")
                    .map((seg) => encodeURIComponent(seg))
                    .join("/"),
                },
                region: { startLine: Math.max(1, f.line) },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
