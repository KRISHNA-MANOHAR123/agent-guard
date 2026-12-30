export { DEFAULT_CONFIG, loadConfig } from "./config.js";
export { parseUnifiedDiff } from "./diff.js";
export { formatHuman, formatJson } from "./format.js";
export { globToRegExp, matchesAnyGlob, normalizePath } from "./glob.js";
export { isDocFile, isTestFile, LINE_RULES, redactSecret } from "./rules.js";
export { scanDiff } from "./scanner.js";
export type {
  AgentGuardConfig,
  Category,
  DiffFile,
  DiffLine,
  FailThreshold,
  Finding,
  ScanResult,
  ScanSummary,
  Severity,
} from "./types.js";
