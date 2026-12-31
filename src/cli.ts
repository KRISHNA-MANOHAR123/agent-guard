#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { DEFAULT_CONFIG, loadConfig } from "./config.js";
import { parseUnifiedDiffStrict } from "./diff.js";
import { formatHuman, formatJson } from "./format.js";
import { startMcpStdioServer } from "./mcp.js";
import { policyToConfig, validatePolicy } from "./policy.js";
import { formatHtml, formatMarkdown, formatSarif } from "./report.js";
import { scanDiff } from "./scanner.js";
import { type AgentGuardConfig, EXIT_CODES, type FailThreshold } from "./types.js";
import { runNodeTestVerify, runNodeTestVerifyAgainstBase } from "./verify.js";

const VERSION = "2.0.0";
const VALID_THRESHOLDS = new Set<FailThreshold>([
  "critical",
  "high",
  "medium",
  "low",
  "none",
]);

const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/~^@:-]+$/;

function validateGitRef(value: string, flagName: string): string {
  if (!value || value.startsWith("-") || !SAFE_GIT_REF_RE.test(value)) {
    throw new CliError(
      `Invalid ${flagName} value "${value}": must be a valid git ref without leading '-'.`,
      EXIT_CODES.INVALID_CONFIG
    );
  }
  return value;
}

function validateConfigPath(configPath: string, cwd = process.cwd()): string {
  if (!configPath || configPath.includes("\0")) {
    throw new CliError("Invalid --config path.", EXIT_CODES.INVALID_CONFIG);
  }
  const repoRoot = fs.realpathSync(cwd);
  const resolved = path.resolve(repoRoot, configPath);
  const rel = path.relative(repoRoot, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new CliError(
      `Invalid --config path "${configPath}": must stay inside the repository root.`,
      EXIT_CODES.INVALID_CONFIG
    );
  }
  if (fs.existsSync(resolved)) {
    const realTarget = fs.realpathSync(resolved);
    const realRel = path.relative(repoRoot, realTarget);
    if (realRel.startsWith("..") || path.isAbsolute(realRel)) {
      throw new CliError(
        `Invalid --config path "${configPath}": symlink resolves outside the repository root.`,
        EXIT_CODES.INVALID_CONFIG
      );
    }
  }
  return resolved;
}

class CliError extends Error {
  constructor(
    message: string,
    public readonly exitCode: number
  ) {
    super(message);
    this.name = "CliError";
  }
}

type OutputFormat = "human" | "json" | "markdown" | "html" | "sarif";

interface CliOptions {
  command: "scan" | "init" | "policy-validate" | "verify" | "mcp" | "status" | "help" | "version";
  staged: boolean;
  base: string;
  range: string;
  stdin: boolean;
  json: boolean;
  format: OutputFormat;
  noColor: boolean;
  failOn?: FailThreshold;
  configPath?: string;
  allow: string[];
  minTests?: number;
  maxSkipped?: number;
  testFiles: string[];
  hook: boolean;
  force: boolean;
}

function printHelp(): void {
  const text = `
diffguard-ai (Agent Guard) v${VERSION}
The Safety and Authorization Layer for AI Coding Agents.
"Trust the changes. Not just the agent."

Usage:
  diffguard-ai [scan|check|report] [options]
  diffguard-ai init [--hook] [--force]
  diffguard-ai policy validate [--config <path>]
  diffguard-ai verify [--base <ref>] [--min-tests <n>] [--max-skipped <n>] [-- <files>]
  diffguard-ai mcp
  diffguard-ai status

Scan Options:
  --staged              Scan staged changes (git diff --cached)
  --base <ref>          Scan diff against a base ref (e.g. origin/main)
  --range <a..b>        Scan an explicit git commit range
  --stdin               Read unified diff from standard input
  --allow <globs>       Comma-separated allowed file globs (scope guard)
  --fail-on <level>     critical | high | medium | low | none (default: high)
  --config <path>       Path to .agent-guard.json config file
  --format <fmt>        human | json | markdown | html | sarif (default: human)
  --json                Shorthand for --format json
  --no-color            Disable ANSI colors in terminal output
  -h, --help            Show this help message
  -v, --version         Show version

Exit Codes:
  0  Clean scan (no findings at or above threshold)
  1  Security or policy findings detected
  2  Invalid CLI arguments or configuration
  3  Scanner or git execution failure
  4  Unexpected internal error
`.trim();
  console.log(text);
}

function parseArgs(argv: string[]): CliOptions {
  const opts: CliOptions = {
    command: "scan",
    staged: false,
    base: "",
    range: "",
    stdin: false,
    json: false,
    format: "human",
    noColor: false,
    allow: [],
    testFiles: [],
    hook: false,
    force: false,
  };

  let i = 0;
  if (argv[0] === "scan" || argv[0] === "check" || argv[0] === "report") {
    opts.command = "scan";
    i = 1;
  } else if (argv[0] === "init") {
    opts.command = "init";
    i = 1;
  } else if (argv[0] === "verify") {
    opts.command = "verify";
    i = 1;
  } else if (argv[0] === "mcp") {
    opts.command = "mcp";
    i = 1;
  } else if (argv[0] === "status") {
    opts.command = "status";
    i = 1;
  } else if (argv[0] === "policy" && argv[1] === "validate") {
    opts.command = "policy-validate";
    i = 2;
  }

  for (; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case "-h":
      case "--help":
        opts.command = "help";
        return opts;
      case "-v":
      case "--version":
        opts.command = "version";
        return opts;
      case "--staged":
      case "--cached":
        opts.staged = true;
        break;
      case "--stdin":
        opts.stdin = true;
        break;
      case "--json":
        opts.json = true;
        opts.format = "json";
        break;
      case "--format": {
        i += 1;
        const fmt = argv[i] as OutputFormat | undefined;
        if (!fmt || !["human", "json", "markdown", "html", "sarif"].includes(fmt)) {
          throw new CliError(
            `Invalid --format value "${argv[i] ?? ""}". Expected: human, json, markdown, html, sarif.`,
            EXIT_CODES.INVALID_CONFIG
          );
        }
        opts.format = fmt;
        opts.json = fmt === "json";
        break;
      }
      case "--no-color":
        opts.noColor = true;
        break;
      case "--hook":
        opts.hook = true;
        break;
      case "--force":
        opts.force = true;
        break;
      case "--base":
        i += 1;
        if (!argv[i]) throw new CliError("Missing value for --base", EXIT_CODES.INVALID_CONFIG);
        opts.base = validateGitRef(argv[i], "--base");
        break;
      case "--range":
        i += 1;
        if (!argv[i]) throw new CliError("Missing value for --range", EXIT_CODES.INVALID_CONFIG);
        opts.range = validateGitRef(argv[i], "--range");
        break;
      case "--config":
        i += 1;
        if (!argv[i]) throw new CliError("Missing value for --config", EXIT_CODES.INVALID_CONFIG);
        opts.configPath = argv[i];
        break;
      case "--allow":
        i += 1;
        if (!argv[i]) throw new CliError("Missing value for --allow", EXIT_CODES.INVALID_CONFIG);
        opts.allow.push(
          ...argv[i]
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean)
        );
        break;
      case "--":
        opts.testFiles.push(...argv.slice(i + 1));
        return opts;
      case "--min-tests": {
        i += 1;
        const n = Number.parseInt(argv[i] ?? "", 10);
        if (!Number.isFinite(n) || n < 0) {
          throw new CliError(`Invalid --min-tests value "${argv[i] ?? ""}".`, EXIT_CODES.INVALID_CONFIG);
        }
        opts.minTests = n;
        break;
      }
      case "--max-skipped": {
        i += 1;
        const n = Number.parseInt(argv[i] ?? "", 10);
        if (!Number.isFinite(n) || n < 0) {
          throw new CliError(`Invalid --max-skipped value "${argv[i] ?? ""}".`, EXIT_CODES.INVALID_CONFIG);
        }
        opts.maxSkipped = n;
        break;
      }
      case "--fail-on": {
        i += 1;
        const level = argv[i] as FailThreshold | undefined;
        if (!level || !VALID_THRESHOLDS.has(level)) {
          throw new CliError(
            `Invalid --fail-on value "${argv[i] ?? ""}". Expected: critical, high, medium, low, none.`,
            EXIT_CODES.INVALID_CONFIG
          );
        }
        opts.failOn = level;
        break;
      }
      default:
        throw new CliError(
          `Unknown option: ${arg}. Run "diffguard-ai --help" for usage.`,
          EXIT_CODES.INVALID_CONFIG
        );
    }
  }

  return opts;
}

function loadConfigOrPolicy(configPath?: string, cwd = process.cwd()): AgentGuardConfig {
  if (configPath) {
    const raw = fs.readFileSync(configPath, "utf8");
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (parsed && typeof parsed === "object" && parsed.version === 1) {
      const validation = validatePolicy(parsed);
      if (!validation.valid || !validation.normalized) {
        throw new Error(`Invalid PolicyV1 file: ${validation.errors.join("; ")}`);
      }
      return policyToConfig(validation.normalized, DEFAULT_CONFIG);
    }
    return loadConfig(configPath, cwd);
  }
  const legacyPath = path.resolve(cwd, ".agent-guard.json");
  if (fs.existsSync(legacyPath)) {
    return loadConfig(undefined, cwd);
  }
  const policyPath = path.resolve(cwd, ".agent-guard-policy.json");
  if (fs.existsSync(policyPath)) {
    const raw = fs.readFileSync(policyPath, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    const validation = validatePolicy(parsed);
    if (!validation.valid || !validation.normalized) {
      throw new Error(`Invalid PolicyV1 file: ${validation.errors.join("; ")}`);
    }
    return policyToConfig(validation.normalized, DEFAULT_CONFIG);
  }
  return loadConfig(undefined, cwd);
}

function loadConfigFromBaseIfAvailable(baseRef: string): AgentGuardConfig | null {
  try {
    const raw = execFileSync("git", ["show", `${baseRef}:./.agent-guard.json`], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 1024 * 1024,
    });
    const parsed = JSON.parse(raw) as Partial<AgentGuardConfig>;
    return {
      failOn:
        parsed.failOn && VALID_THRESHOLDS.has(parsed.failOn)
          ? parsed.failOn
          : DEFAULT_CONFIG.failOn,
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
  } catch {
    return null;
  }
}

function buildUntrackedDiffs(): string {
  const listOut = execFileSync("git", ["ls-files", "--others", "--exclude-standard"], {
    encoding: "utf8",
    maxBuffer: 5 * 1024 * 1024,
  });

  const repoRoot = fs.realpathSync(process.cwd());
  const chunks: string[] = [];
  for (const relPath of listOut.split(/\r?\n/)) {
    const trimmed = relPath.trim();
    if (!trimmed) continue;
    try {
      const fullPath = path.resolve(repoRoot, trimmed);
      // Do not follow paths escaping the repository root (including via parent symlinks)
      if (!fullPath.startsWith(repoRoot + path.sep) && fullPath !== repoRoot) continue;
      const realParent = fs.realpathSync(path.dirname(fullPath));
      if (!realParent.startsWith(repoRoot + path.sep) && realParent !== repoRoot) continue;
      const stat = fs.lstatSync(fullPath);
      if (stat.isSymbolicLink() || !stat.isFile() || stat.size > 2 * 1024 * 1024) continue;
      const buf = fs.readFileSync(fullPath);
      const hasNul = buf.includes(0);
      // Scan text portions even when NUL bytes are present so attackers cannot
      // hide secrets behind a trailing `\0` byte.
      const content = hasNul
        ? buf.toString("utf8").replace(/\0/g, " ")
        : buf.toString("utf8");
      const lines = content.split(/\r\n|\r|\n/);
      const body = lines.map((l) => `+${l}`).join("\n");
      const norm = trimmed.replace(/\\/g, "/");
      chunks.push(
        `diff --git a/${norm} b/${norm}\nnew file mode 100644\n--- /dev/null\n+++ b/${norm}\n@@ -0,0 +1,${lines.length} @@\n${body}\n`
      );
    } catch {
      continue;
    }
  }
  return chunks.join("");
}

function assertSafeGitRef(ref: string, flagName: string): string {
  if (!ref || ref.startsWith("-") || /[\s\0=]/.test(ref)) {
    throw new CliError(
      `Invalid ${flagName} value "${ref}": must not start with '-' or contain whitespace, NUL, or '='.`,
      EXIT_CODES.INVALID_CONFIG
    );
  }
  const parts = ref.split("...").join("..").split("..").filter(Boolean);
  for (const part of parts) {
    try {
      execFileSync(
        "git",
        ["rev-parse", "--verify", "--quiet", "--end-of-options", `${part}^{commit}`],
        { stdio: "ignore" }
      );
    } catch {
      throw new CliError(
        `Invalid ${flagName} ref "${part}": could not resolve to a commit.`,
        EXIT_CODES.INVALID_CONFIG
      );
    }
  }
  return ref;
}

function readGitDiff(opts: CliOptions): string {
  if (opts.stdin) {
    const input = fs.readFileSync(0, "utf8");
    const parsed = parseUnifiedDiffStrict(input);
    if (parsed.error) {
      throw new CliError(parsed.error, EXIT_CODES.SCAN_FAILURE);
    }
    return input;
  }

  const args = [
    "-c",
    "diff.mnemonicPrefix=false",
    "-c",
    "diff.noprefix=false",
    "diff",
    "-a",
    "--no-textconv",
    "--no-color",
    "--no-ext-diff",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--unified=3",
  ];
  let includeUntracked = false;

  if (opts.range) {
    args.push(assertSafeGitRef(opts.range, "--range"), "--");
  } else if (opts.base) {
    args.push(`${assertSafeGitRef(opts.base, "--base")}...HEAD`, "--");
  } else if (opts.staged) {
    args.push("--cached", "--");
  } else {
    includeUntracked = true;
    try {
      execFileSync("git", ["rev-parse", "--verify", "HEAD"], { stdio: "ignore" });
      args.push("HEAD", "--");
    } catch {
      args.push("--cached", "--");
    }
  }

  let diff = "";
  try {
    diff = execFileSync("git", args, {
      encoding: "utf8",
      maxBuffer: 25 * 1024 * 1024,
    });
  } catch (err) {
    throw new CliError(
      `Git diff failed (check ref/shallow clone): ${err instanceof Error ? err.message : String(err)}`,
      EXIT_CODES.SCAN_FAILURE
    );
  }

  if (includeUntracked) {
    try {
      return diff + "\n" + buildUntrackedDiffs();
    } catch (err) {
      throw new CliError(
        `Failed to inspect untracked files: ${err instanceof Error ? err.message : String(err)}`,
        EXIT_CODES.SCAN_FAILURE
      );
    }
  }
  return diff;
}

function runInit(opts: CliOptions): number {
  const cwd = process.cwd();
  const configFile = path.resolve(cwd, ".agent-guard.json");

  if (!fs.existsSync(configFile) || opts.force) {
    fs.writeFileSync(configFile, JSON.stringify(DEFAULT_CONFIG, null, 2) + "\n", "utf8");
    console.log(`Created ${configFile}`);
  } else {
    console.log(`Config already exists at ${configFile} (use --force to overwrite)`);
  }

  if (opts.hook) {
    const hooksDir = path.resolve(cwd, ".git", "hooks");
    if (!fs.existsSync(hooksDir)) {
      console.error("Error: .git/hooks not found. Initialize a git repository first.");
      return EXIT_CODES.SCAN_FAILURE;
    }
    const hookFile = path.join(hooksDir, "pre-commit");
    if (!fs.existsSync(hookFile) || opts.force) {
      const script = [
        "#!/bin/sh",
        "# Installed by diffguard-ai init --hook",
        "if command -v diffguard-ai >/dev/null 2>&1; then",
        "  diffguard-ai scan --staged",
        "elif command -v dg >/dev/null 2>&1; then",
        "  dg scan --staged",
        "else",
        "  echo \"diffguard-ai not installed on PATH. Install it outside the repo checkout (e.g. npm install -g diffguard-ai).\" >&2",
        "  exit 1",
        "fi",
        "",
      ].join("\n");
      fs.writeFileSync(hookFile, script, { encoding: "utf8", mode: 0o755 });
      console.log(`Installed pre-commit hook at ${hookFile}`);
    } else {
      console.log(`Pre-commit hook already exists at ${hookFile} (use --force to overwrite)`);
    }
  }

  return EXIT_CODES.OK;
}

function runPolicyValidate(opts: CliOptions): number {
  const target = path.resolve(process.cwd(), opts.configPath ?? ".agent-guard-policy.json");
  if (!fs.existsSync(target)) {
    throw new CliError(`Policy file not found: ${target}`, EXIT_CODES.INVALID_CONFIG);
  }
  const raw = fs.readFileSync(target, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new CliError(
      `Invalid JSON in ${target}: ${err instanceof Error ? err.message : String(err)}`,
      EXIT_CODES.INVALID_CONFIG
    );
  }
  const result = validatePolicy(parsed);
  if (!result.valid) {
    console.error(`Policy invalid (${result.errors.length} error(s)):`);
    for (const e of result.errors) console.error(`  - ${e}`);
    return EXIT_CODES.INVALID_CONFIG;
  }
  console.log(`Policy valid: ${target}`);
  for (const w of result.warnings) console.log(`  warning: ${w}`);
  return EXIT_CODES.OK;
}

function main(): number {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.command === "help") {
    printHelp();
    return EXIT_CODES.OK;
  }

  if (opts.command === "version") {
    console.log(VERSION);
    return EXIT_CODES.OK;
  }

  if (opts.command === "init") {
    return runInit(opts);
  }

  if (opts.command === "policy-validate") {
    return runPolicyValidate(opts);
  }

  if (opts.command === "mcp") {
    startMcpStdioServer();
    return EXIT_CODES.OK;
  }

  if (opts.command === "status") {
    console.log(
      JSON.stringify(
        {
          name: "diffguard-ai",
          version: VERSION,
          runtimeDependencies: 0,
          hasLocalConfig: fs.existsSync(path.resolve(process.cwd(), ".agent-guard.json")),
          hasPreCommitHook: fs.existsSync(path.resolve(process.cwd(), ".git", "hooks", "pre-commit")),
          exitCodes: EXIT_CODES,
        },
        null,
        2
      )
    );
    return EXIT_CODES.OK;
  }

  if (opts.command === "verify") {
    const res = opts.base
      ? runNodeTestVerifyAgainstBase(opts.testFiles, {
          baseRef: opts.base,
          minTests: opts.minTests,
          maxSkipped: opts.maxSkipped,
        })
      : runNodeTestVerify(opts.testFiles, {
          minTests: opts.minTests,
          maxSkipped: opts.maxSkipped,
        });
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.passed) {
      const baseNote =
        opts.base && "baseTests" in res && typeof res.baseTests === "number"
          ? ` vs base ${opts.base}: ${res.baseTests}`
          : "";
      console.log(
        `VERIFY PASS  ${res.summary.pass}/${res.summary.tests} passed (${res.summary.skipped} skipped${baseNote})`
      );
    } else {
      console.error(`VERIFY FAIL  ${res.reasons.join(" | ")}`);
    }
    return res.passed ? EXIT_CODES.OK : EXIT_CODES.FINDINGS;
  }

  let loaded: AgentGuardConfig;
  try {
    const usesGit = Boolean(opts.base) || opts.staged;
    if (usesGit && !opts.configPath) {
      // Security invariant: in --base and --staged mode, NEVER use the working
      // tree's .agent-guard.json. If the base commit has no config, use DEFAULT_CONFIG.
      loaded = loadConfigFromBaseIfAvailable(opts.base || "HEAD") ?? {
        ...DEFAULT_CONFIG,
        allow: [...DEFAULT_CONFIG.allow],
        ignore: [...DEFAULT_CONFIG.ignore],
        protectedPaths: [...DEFAULT_CONFIG.protectedPaths],
        disabledRules: [],
      };
    } else {
      const safeConfigPath = opts.configPath ? validateConfigPath(opts.configPath) : undefined;
      loaded = loadConfigOrPolicy(safeConfigPath);
    }
  } catch (err) {
    throw new CliError(
      `Invalid configuration: ${err instanceof Error ? err.message : String(err)}`,
      EXIT_CODES.INVALID_CONFIG
    );
  }

  const config: AgentGuardConfig = {
    ...loaded,
    failOn: opts.failOn ?? loaded.failOn,
    allow: opts.allow.length > 0 ? opts.allow : loaded.allow,
  };

  const diffText = readGitDiff(opts);
  const result = scanDiff(diffText, config);

  switch (opts.format) {
    case "json":
      console.log(formatJson(result));
      break;
    case "markdown":
      console.log(formatMarkdown(result));
      break;
    case "html":
      console.log(formatHtml(result));
      break;
    case "sarif":
      console.log(formatSarif(result, VERSION));
      break;
    default: {
      const useColor = !opts.noColor && process.stdout.isTTY && !process.env.NO_COLOR;
      console.log(formatHuman(result, Boolean(useColor)));
      break;
    }
  }

  return result.passed ? EXIT_CODES.OK : EXIT_CODES.FINDINGS;
}

try {
  process.exitCode = main();
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`diffguard-ai error: ${message}`);
  process.exitCode = err instanceof CliError ? err.exitCode : EXIT_CODES.INTERNAL_ERROR;
}
