export type Severity = "critical" | "high" | "medium" | "low";

export type FailThreshold = Severity | "none";

export type Category =
  | "secret"
  | "test-integrity"
  | "dangerous"
  | "debug"
  | "error-handling"
  | "scope";

export type EnforcementAction = "block" | "approval" | "review" | "warn" | "allow";

export const EXIT_CODES = {
  OK: 0,
  FINDINGS: 1,
  INVALID_CONFIG: 2,
  SCAN_FAILURE: 3,
  INTERNAL_ERROR: 4,
} as const;

export type ExitCode = (typeof EXIT_CODES)[keyof typeof EXIT_CODES];

export interface Finding {
  ruleId: string;
  severity: Severity;
  category: Category;
  file: string;
  line: number;
  message: string;
  snippet?: string;
  suggestion: string;
  evidence?: string;
}

export interface Suppression {
  ruleId: string;
  file: string;
  line: number;
  reason: string;
}

export interface RiskFactor {
  category: Category | "config-tamper" | "large-change";
  count: number;
  points: number;
  explanation: string;
}

export interface RiskAssessment {
  score: number;
  maxScore: number;
  level: Severity | "none";
  criticalOverride: boolean;
  factors: RiskFactor[];
  summary: string;
  recommendedAction: string;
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
  suppressedFindings?: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<Category, number>;
}

export interface ScanResult {
  passed: boolean;
  failOn: FailThreshold;
  summary: ScanSummary;
  findings: Finding[];
  suppressions?: Suppression[];
  risk?: RiskAssessment;
}

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};
