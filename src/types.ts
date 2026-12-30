export type Severity = "critical" | "high" | "medium" | "low";

export type FailThreshold = Severity | "none";

export type Category =
  | "secret"
  | "test-integrity"
  | "dangerous"
  | "debug"
  | "error-handling"
  | "scope";

export interface Finding {
  ruleId: string;
  severity: Severity;
  category: Category;
  file: string;
  line: number;
  message: string;
  snippet?: string;
  suggestion: string;
}

export interface DiffLine {
  type: "add" | "del" | "context";
  content: string;
  newLine?: number;
  oldLine?: number;
}

export interface DiffFile {
  path: string;
  oldPath?: string;
  status: "added" | "modified" | "deleted" | "renamed";
  isBinary: boolean;
  addedLines: number;
  deletedLines: number;
  lines: DiffLine[];
}

export interface AgentGuardConfig {
  failOn: FailThreshold;
  maxFiles: number;
  maxLines: number;
  allow: string[];
  ignore: string[];
  protectedPaths: string[];
  disabledRules: string[];
}

export interface ScanSummary {
  filesScanned: number;
  addedLines: number;
  deletedLines: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<Category, number>;
}

export interface ScanResult {
  passed: boolean;
  failOn: FailThreshold;
  summary: ScanSummary;
  findings: Finding[];
}

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};
