import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type TestRunnerName = "node" | "pytest" | "go" | "jest" | "vitest";

export interface NodeTestSummary {
  tests: number;
  pass: number;
  fail: number;
  skipped: number;
  cancelled: number;
  todo: number;
  parsed: boolean;
}

/**
 * Parses summary output from pytest, Go test, Jest, Vitest, or Node's test runner
 * into a unified TestSummary shape.
 */
export function parseTestOutput(output: string, runner: TestRunnerName = "node"): NodeTestSummary {
  const empty: NodeTestSummary = {
    tests: 0,
    pass: 0,
    fail: 0,
    skipped: 0,
    cancelled: 0,
    todo: 0,
    parsed: false,
  };

  if (runner === "node") return parseNodeTestOutput(output);

  if (runner === "pytest") {
    const passed = Number.parseInt(/(\d+)\s+passed\b/i.exec(output)?.[1] ?? "0", 10);
    const failed = Number.parseInt(/(\d+)\s+(?:failed|error(?:s)?)\b/i.exec(output)?.[1] ?? "0", 10);
    const skipped = Number.parseInt(/(\d+)\s+(?:skipped|xfailed)\b/i.exec(output)?.[1] ?? "0", 10);
    const total = passed + failed + skipped;
    if (total === 0) return empty;
    return { tests: total, pass: passed, fail: failed, skipped, cancelled: 0, todo: 0, parsed: true };
  }

  if (runner === "jest" || runner === "vitest") {
    const line = /^\s*Tests?:?\s+(.+)$/im.exec(output)?.[1];
    if (!line) return empty;
    const pass = Number.parseInt(/(\d+)\s+passed\b/i.exec(line)?.[1] ?? "0", 10);
    const fail = Number.parseInt(/(\d+)\s+failed\b/i.exec(line)?.[1] ?? "0", 10);
    const skipped = Number.parseInt(/(\d+)\s+(?:skipped|pending|todo)\b/i.exec(line)?.[1] ?? "0", 10);
    const totalMatch = /(\d+)\s+total\b/i.exec(line) ?? /\((\d+)\)\s*$/.exec(line);
    const tests = totalMatch ? Number.parseInt(totalMatch[1], 10) : pass + fail + skipped;
    if (tests === 0) return empty;
    return { tests, pass, fail, skipped, cancelled: 0, todo: 0, parsed: true };
  }

  if (runner === "go") {
    const pass = (output.match(/^--- PASS:/gm) ?? []).length;
    const fail = (output.match(/^--- FAIL:/gm) ?? []).length;
    const skipped = (output.match(/^--- SKIP:/gm) ?? []).length;
    const total = pass + fail + skipped;
    if (total === 0) return empty;
    return { tests: total, pass, fail, skipped, cancelled: 0, todo: 0, parsed: true };
  }

  return empty;
}

export interface VerifyResult {
  passed: boolean;
  exitCode: number;
  summary: NodeTestSummary;
  reasons: string[];
  output: string;
}

/**
 * Parses summary counters emitted by Node's built-in test runner (`node --test`).
 */
export function parseNodeTestOutput(output: string): NodeTestSummary {
  const num = (label: string): number | null => {
    const m = new RegExp(`^\\s*(?:ℹ|#)\\s*${label}\\s+(\\d+)\\s*$`, "m").exec(output);
    return m ? Number.parseInt(m[1], 10) : null;
  };

  const tests = num("tests");
  const pass = num("pass");
  const fail = num("fail");
  const skipped = num("skipped");
  const cancelled = num("cancelled");
  const todo = num("todo");

  if (tests === null || pass === null || fail === null) {
    return {
      tests: 0,
      pass: 0,
      fail: 0,
      skipped: 0,
      cancelled: 0,
      todo: 0,
      parsed: false,
    };
  }

  return {
    tests,
    pass,
    fail,
    skipped: skipped ?? 0,
    cancelled: cancelled ?? 0,
    todo: todo ?? 0,
    parsed: true,
  };
}

/**
 * Runs `node --test <args>` (or evaluates provided output) and fails if:
 * - the test process exits non-zero,
 * - fewer tests executed than `minTests`,
 * - more tests were skipped than `maxSkipped` (when specified),
 * - or the test summary could not be parsed.
 */
export function evaluateVerifyResult(
  exitCode: number,
  output: string,
  opts: { minTests?: number; maxSkipped?: number } = {}
): VerifyResult {
  const summary = parseNodeTestOutput(output);
  const reasons: string[] = [];

  if (exitCode !== 0) {
    reasons.push(`Test runner exited with code ${exitCode}.`);
  }
  if (!summary.parsed) {
    reasons.push("Could not parse Node test summary counters.");
  } else {
    if (summary.fail > 0) {
      reasons.push(`${summary.fail} test(s) failed.`);
    }
    if (summary.cancelled > 0) {
      reasons.push(`${summary.cancelled} test(s) were cancelled.`);
    }
    if (opts.minTests !== undefined && summary.tests < opts.minTests) {
      reasons.push(`Test count dropped: ran ${summary.tests}, expected at least ${opts.minTests}.`);
    }
    if (opts.maxSkipped !== undefined && summary.skipped > opts.maxSkipped) {
      reasons.push(`Too many skipped tests: ${summary.skipped} (limit: ${opts.maxSkipped}).`);
    }
  }

  return {
    passed: reasons.length === 0,
    exitCode,
    summary,
    reasons,
    output,
  };
}

function cleanTestEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

export function runNodeTestVerify(
  testArgs: string[],
  opts: { cwd?: string; minTests?: number; maxSkipped?: number } = {}
): VerifyResult {
  const res = spawnSync(
    process.execPath,
    ["--test", "--test-reporter=tap", ...testArgs],
    {
      cwd: opts.cwd ?? process.cwd(),
      env: cleanTestEnv(),
      encoding: "utf8",
      maxBuffer: 20 * 1024 * 1024,
    }
  );
  const combined = `${res.stdout ?? ""}\n${res.stderr ?? ""}`;
  return evaluateVerifyResult(res.status ?? 1, combined, opts);
}

export interface VerifyAgainstBaseResult extends VerifyResult {
  baseRef: string;
  baseTests?: number;
}

/**
 * Runs `node --test` on both the current working tree and a clean detached
 * worktree of `baseRef`. Fails if the current run fails, skips too many tests,
 * or executes fewer tests than `baseRef` (or `minTests`, whichever is higher).
 *
 * Always ignores `.agent-guard.json` so PR/uncommitted config cannot weaken verify.
 */
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/~^@:-]+$/;

export function runNodeTestVerifyAgainstBase(
  testArgs: string[],
  opts: { cwd?: string; baseRef: string; minTests?: number; maxSkipped?: number }
): VerifyAgainstBaseResult {
  if (
    !opts.baseRef ||
    opts.baseRef.startsWith("-") ||
    !SAFE_GIT_REF_RE.test(opts.baseRef)
  ) {
    throw new Error(`Invalid base git ref "${opts.baseRef}".`);
  }
  const cwd = path.resolve(opts.cwd ?? process.cwd());
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "dg-verify-base-"));
  const worktreeDir = path.join(tmpRoot, "base");

  let baseTests: number | undefined;
  let baseError: string | null = null;

  try {
    execFileSync("git", ["worktree", "add", "--detach", worktreeDir, opts.baseRef], {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const baseRes = spawnSync(
      process.execPath,
      ["--test", "--test-reporter=tap", ...testArgs],
      {
        cwd: worktreeDir,
        env: cleanTestEnv(),
        encoding: "utf8",
        maxBuffer: 20 * 1024 * 1024,
      }
    );
    const baseCombined = `${baseRes.stdout ?? ""}\n${baseRes.stderr ?? ""}`;
    const baseSummary = parseNodeTestOutput(baseCombined);
    if (!baseSummary.parsed) {
      baseError = `Could not parse baseline Node test summary on "${opts.baseRef}".`;
    } else {
      baseTests = baseSummary.tests;
    }
  } catch (err) {
    baseError = `Failed to inspect baseline "${opts.baseRef}": ${
      err instanceof Error ? err.message : String(err)
    }`;
  } finally {
    try {
      execFileSync("git", ["worktree", "remove", "--force", worktreeDir], {
        cwd,
        stdio: "ignore",
      });
    } catch {
      // Worktree may not have been created
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  const effectiveMinTests =
    baseTests !== undefined
      ? Math.max(opts.minTests ?? 0, baseTests)
      : opts.minTests;

  const current = runNodeTestVerify(testArgs, {
    cwd,
    minTests: effectiveMinTests,
    maxSkipped: opts.maxSkipped,
  });

  if (baseError) {
    return {
      ...current,
      passed: false,
      reasons: [baseError, ...current.reasons],
      baseRef: opts.baseRef,
      baseTests,
    };
  }

  if (baseTests !== undefined && current.summary.parsed && current.summary.tests < baseTests) {
    const baseMsg = `Test count dropped vs base "${opts.baseRef}": ran ${current.summary.tests}, base ran ${baseTests}.`;
    const reasons = current.reasons.some((r) => r.startsWith("Test count dropped"))
      ? current.reasons.map((r) => (r.startsWith("Test count dropped") ? baseMsg : r))
      : [baseMsg, ...current.reasons];
    return {
      ...current,
      passed: false,
      reasons,
      baseRef: opts.baseRef,
      baseTests,
    };
  }

  return {
    ...current,
    baseRef: opts.baseRef,
    baseTests,
  };
}
