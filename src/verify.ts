import { spawnSync } from "node:child_process";

export interface NodeTestSummary {
  tests: number;
  pass: number;
  fail: number;
  skipped: number;
  cancelled: number;
  todo: number;
  parsed: boolean;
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

export function runNodeTestVerify(
  testArgs: string[],
  opts: { cwd?: string; minTests?: number; maxSkipped?: number } = {}
): VerifyResult {
  const res = spawnSync(process.execPath, ["--test", ...testArgs], {
    cwd: opts.cwd ?? process.cwd(),
    encoding: "utf8",
    maxBuffer: 20 * 1024 * 1024,
  });
  const combined = `${res.stdout ?? ""}\n${res.stderr ?? ""}`;
  return evaluateVerifyResult(res.status ?? 1, combined, opts);
}
