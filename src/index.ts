export { AuditLog, type AuditEvent, type AuditEventType } from "./audit.js";
export {
  authorizeOperation,
  parseShellCommand,
  type AuthDecision,
  type AuthRequest,
  type AuthResult,
  type ParsedShellCommand,
} from "./auth.js";
export {
  handleMcpRequest,
  MCP_TOOLS,
  startMcpStdioServer,
  type JsonRpcRequest,
  type JsonRpcResponse,
} from "./mcp.js";
export {
  evaluateVerifyResult,
  parseNodeTestOutput,
  parseTestOutput,
  runNodeTestVerify,
  runNodeTestVerifyAgainstBase,
  type NodeTestSummary,
  type TestRunnerName,
  type VerifyAgainstBaseResult,
  type VerifyResult,
} from "./verify.js";
export {
  isJsTsFile,
  scanJsTsAddedCode,
  stripJsComments,
  type SyntaxFinding,
} from "./syntax.js";
export { DEFAULT_CONFIG, loadConfig } from "./config.js";
export { parseUnifiedDiff, parseUnifiedDiffStrict, unquoteGitPath } from "./diff.js";
export { formatHuman, formatJson } from "./format.js";
export {
  globToRegExp,
  matchesAnyGlob,
  normalizePath,
  validateGlobPattern,
  validateSafeRelativePath,
} from "./glob.js";
export {
  migrateLegacyConfig,
  POLICY_PROFILES,
  policyToConfig,
  validatePolicy,
  type PolicyRuleConfig,
  type PolicyV1,
  type PolicyValidationResult,
} from "./policy.js";
export { formatHtml, formatMarkdown, formatSarif } from "./report.js";
export { assessRisk } from "./risk.js";
export {
  ASSERTION_LINE_RE,
  isDocFile,
  isTestFile,
  LINE_RULES,
  PRIVATE_KEY_BEGIN_RE,
  PRIVATE_KEY_END_RE,
  redactAllSecrets,
  redactSecret,
} from "./rules.js";
export { scanDiff } from "./scanner.js";
export {
  evaluateTaskScope,
  revokeTaskScope,
  validateFilesAgainstScope,
  type ScopeDecision,
  type ScopePermission,
  type TaskScope,
} from "./scope.js";
export {
  EXIT_CODES,
  SEVERITY_RANK,
  type AgentGuardConfig,
  type Category,
  type DiffFile,
  type DiffLine,
  type EnforcementAction,
  type ExitCode,
  type FailThreshold,
  type Finding,
  type RiskAssessment,
  type RiskFactor,
  type ScanResult,
  type ScanSummary,
  type Severity,
  type Suppression,
} from "./types.js";
