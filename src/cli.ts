#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { DEFAULT_CONFIG, loadConfig } from "./config.js";
import { formatHuman, formatJson } from "./format.js";
import { scanDiff } from "./scanner.js";
import type { AgentGuardConfig, FailThreshold } from "./types.js";

const VERSION = "0.1.0";
const VALID_THRESHOLDS = new Set<FailThreshold>([
  "critical",
  "high",
  "medium",
  "low",
  "none",
]);

interface CliOptions {
  command: "scan" | "init" | "help" | "version";
  staged: boolean;
  base: string;
  range: string;
  stdin: boolean;
  json: boolean;
  noColor: boolean;
  failOn?: FailThreshold;
  configPath?: string;
  allow: string[];
  hook: boolean;
  force: boolean;
}

function printHelp(): void {
  const text = `
agent-guard v${VERSION}
Zero-dependency safety, secret, test-integrity, and scope guard for AI coding agents.

Usage:
  agent-guard [scan] [options]
  agent-guard init [--hook] [--force]

Scan Options:
  --staged              Scan staged changes (git diff --cached)
  --base <ref>          Scan diff against a base ref (e.g. origin/main)
  --range <a..b>        Scan an explicit git commit range
  --stdin               Read unified diff from standard input
  --allow <globs>       Comma-separated allowed file globs (scope guard)
  --fail-on <level>     critical | high | medium | low | none (default: high)
  --config <path>       Path to .agent-guard.json config file
  --json                Emit structured JSON output for AI agents
  --no-color            Disable ANSI colors in terminal output
  -h, --help            Show this help message
  -v, --version         Show version

Init Options:
  --hook                Install a git pre-commit hook (.git/hooks/pre-commit)
  --force               Overwrite existing .agent-guard.json or hook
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
    noColor: false,
    allow: [],
    hook: false,
    force: false,
  };

  let i = 0;
  if (argv[0] === "scan" || argv[0] === "init") {
    opts.command = argv[0];
    i = 1;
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
        break;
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
        if (!argv[i]) throw new Error("Missing value for --base");
        opts.base = argv[i];
        break;
      case "--range":
        i += 1;
        if (!argv[i]) throw new Error("Missing value for --range");
        opts.range = argv[i];
        break;
      case "--config":
        i += 1;
        if (!argv[i]) throw new Error("Missing value for --config");
        opts.configPath = argv[i];
        break;
      case "--allow":
        i += 1;
        if (!argv[i]) throw new Error("Missing value for --allow");
        opts.allow.push(
          ...argv[i]
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean)
        );
        break;
      case "--fail-on": {
        i += 1;
        const level = argv[i] as FailThreshold | undefined;
        if (!level || !VALID_THRESHOLDS.has(level)) {
          throw new Error(
            `Invalid --fail-on value "${argv[i] ?? ""}". Expected: critical, high, medium, low, none.`
          );
        }
        opts.failOn = level;
        break;
      }
      default:
        throw new Error(`Unknown option: ${arg}. Run "agent-guard --help" for usage.`);
    }
  }

  return opts;
}

function readGitDiff(opts: CliOptions): string {
  if (opts.stdin) {
    return fs.readFileSync(0, "utf8");
  }

  const args = ["diff", "--no-color", "--no-ext-diff", "--unified=3"];
  if (opts.range) {
    args.push(opts.range);
  } else if (opts.base) {
    args.push(`${opts.base}...HEAD`);
  } else if (opts.staged) {
    args.push("--cached");
  } else {
    // Check working tree vs HEAD if HEAD exists, else staged/working diff
    try {
      execFileSync("git", ["rev-parse", "--verify", "HEAD"], { stdio: "ignore" });
      args.push("HEAD");
    } catch {
      args.push("--cached");
    }
  }

  return execFileSync("git", args, {
    encoding: "utf8",
    maxBuffer: 25 * 1024 * 1024,
  });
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
      return 1;
    }
    const hookFile = path.join(hooksDir, "pre-commit");
    if (!fs.existsSync(hookFile) || opts.force) {
      const script = [
        "#!/bin/sh",
        "# Installed by agent-guard init --hook",
        "npx --no-install agent-guard scan --staged",
        "",
      ].join("\n");
      fs.writeFileSync(hookFile, script, { encoding: "utf8", mode: 0o755 });
      console.log(`Installed pre-commit hook at ${hookFile}`);
    } else {
      console.log(`Pre-commit hook already exists at ${hookFile} (use --force to overwrite)`);
    }
  }

  return 0;
}

function main(): number {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.command === "help") {
    printHelp();
    return 0;
  }

  if (opts.command === "version") {
    console.log(VERSION);
    return 0;
  }

  if (opts.command === "init") {
    return runInit(opts);
  }

  const loaded: AgentGuardConfig = loadConfig(opts.configPath);
  const config: AgentGuardConfig = {
    ...loaded,
    failOn: opts.failOn ?? loaded.failOn,
    allow: opts.allow.length > 0 ? opts.allow : loaded.allow,
  };

  const diffText = readGitDiff(opts);
  const result = scanDiff(diffText, config);

  if (opts.json) {
    console.log(formatJson(result));
  } else {
    const useColor = !opts.noColor && process.stdout.isTTY && !process.env.NO_COLOR;
    console.log(formatHuman(result, Boolean(useColor)));
  }

  return result.passed ? 0 : 1;
}

try {
  process.exitCode = main();
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`agent-guard error: ${message}`);
  process.exitCode = 2;
}
