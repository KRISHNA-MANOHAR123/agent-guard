import fs from "node:fs";
import path from "node:path";
import type { AgentGuardConfig, FailThreshold } from "./types.js";

const VALID_THRESHOLDS = new Set<FailThreshold>([
  "critical",
  "high",
  "medium",
  "low",
  "none",
]);

export const DEFAULT_CONFIG: AgentGuardConfig = {
  failOn: "high",
  maxFiles: 25,
  maxLines: 800,
  allow: [],
  ignore: [
    "**/node_modules/**",
    "**/dist/**",
    "**/build/**",
    "**/*.min.js",
    "**/*.min.css",
  ],
  protectedPaths: [
    ".agent-guard.json",
    ".gitattributes",
    ".git/info/attributes",
    ".github/workflows/**",
    ".github/actions/**",
    ".env*",
    "**/.env*",
    ".npmrc",
    "**/.npmrc",
    ".yarnrc.yml",
    "**/migrations/**",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "terraform/**",
    "pyproject.toml",
    "tox.ini",
    "pytest.ini",
    ".coveragerc",
  ],
  disabledRules: [],
};

export function loadConfig(configPath?: string, cwd = process.cwd()): AgentGuardConfig {
  const candidates = configPath
    ? [path.resolve(cwd, configPath)]
    : [path.resolve(cwd, ".agent-guard.json")];

  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) {
      if (configPath) {
        throw new Error(`Config file not found: ${candidate}`);
      }
      continue;
    }

    const raw = fs.readFileSync(candidate, "utf8");
    const parsed = JSON.parse(raw) as Partial<AgentGuardConfig>;

    const failOn =
      parsed.failOn && VALID_THRESHOLDS.has(parsed.failOn)
        ? parsed.failOn
        : DEFAULT_CONFIG.failOn;

    return {
      failOn,
      maxFiles:
        typeof parsed.maxFiles === "number" && parsed.maxFiles > 0
          ? parsed.maxFiles
          : DEFAULT_CONFIG.maxFiles,
      maxLines:
        typeof parsed.maxLines === "number" && parsed.maxLines > 0
          ? parsed.maxLines
          : DEFAULT_CONFIG.maxLines,
      allow: Array.isArray(parsed.allow) ? parsed.allow.map(String) : [...DEFAULT_CONFIG.allow],
      ignore: Array.isArray(parsed.ignore)
        ? parsed.ignore.map(String)
        : [...DEFAULT_CONFIG.ignore],
      protectedPaths: Array.isArray(parsed.protectedPaths)
        ? parsed.protectedPaths.map(String)
        : [...DEFAULT_CONFIG.protectedPaths],
      disabledRules: Array.isArray(parsed.disabledRules)
        ? parsed.disabledRules.map(String)
        : [],
    };
  }

  return {
    ...DEFAULT_CONFIG,
    allow: [...DEFAULT_CONFIG.allow],
    ignore: [...DEFAULT_CONFIG.ignore],
    protectedPaths: [...DEFAULT_CONFIG.protectedPaths],
    disabledRules: [],
  };
}
