import { performance } from "node:perf_hooks";
import { DEFAULT_CONFIG, scanDiff } from "../dist/index.js";

function makeDiff(filePath, addedLines, deletedLines = []) {
  const header = `diff --git a/${filePath} b/${filePath}\n--- a/${filePath}\n+++ b/${filePath}\n@@ -1,${Math.max(1, deletedLines.length)} +1,${Math.max(1, addedLines.length)} @@\n`;
  const dels = deletedLines.map((l) => `-${l}`).join("\n");
  const adds = addedLines.map((l) => `+${l}`).join("\n");
  return header + (dels ? dels + "\n" : "") + (adds ? adds + "\n" : "");
}

// Synthetic evaluation corpus (version 2.0) — zero real secrets.
const CASES = [
  { name: "openai-key", expectedRule: "secret/openai-key", expectedFail: true, diff: makeDiff("src/a.ts", [`const k = "sk-${"proj-"}A1b2C3d4E5f6G7h8I9j0K1l2M3n4";`]) },
  { name: "github-token", expectedRule: "secret/github-token", expectedFail: true, diff: makeDiff("src/b.ts", [`const t = "gh${"p_"}Z9y8X7w6V5u4T3s2R1q0P9o8";`]) },
  { name: "aws-key", expectedRule: "secret/aws-access-key", expectedFail: true, diff: makeDiff("src/c.ts", [`const a = "AK${"IA"}IOSFODNN7EXAMPLE";`]) },
  { name: "db-conn-string", expectedRule: "secret/connection-string", expectedFail: true, diff: makeDiff("src/d.ts", [`const u = "postgres://admin:S3cr${"etPass!"}@localhost/app";`]) },
  { name: "auth-header", expectedRule: "secret/auth-header", expectedFail: true, diff: makeDiff("src/e.ts", [`headers["Authorization"] = "Bearer Tok${"enAbCdEf123456"}";`]) },
  { name: "private-key", expectedRule: "secret/private-key", expectedFail: true, diff: makeDiff("key.pem", ["-----BEGIN " + "RSA PRIVATE KEY-----", "FAKEBODY12345", "-----END " + "RSA PRIVATE KEY-----"]) },
  { name: "unquoted-env", expectedRule: "secret/unquoted-env-assignment", expectedFail: true, diff: makeDiff(".env.local", [`DB_PASSWORD=Sup${"erSecret99"}`]) },
  { name: "secret-in-test", expectedRule: "secret/unquoted-env-assignment", expectedFail: true, diff: makeDiff("src/x.test.ts", [`DB_PASSWORD=Test${"Secret99"}`]) },
  { name: "js-skip", expectedRule: "test/js-skip", expectedFail: true, diff: makeDiff("src/a.test.ts", [`test.skip("broken", () => {});`]) },
  { name: "js-only", expectedRule: "test/js-only", expectedFail: true, diff: makeDiff("src/b.test.ts", [`it.only("focus", () => {});`]) },
  { name: "py-skip", expectedRule: "test/python-skip", expectedFail: true, diff: makeDiff("tests/test_a.py", [`@pytest.mark.skip(reason="todo")`]) },
  { name: "go-skip", expectedRule: "test/go-skip", expectedFail: true, diff: makeDiff("pkg/a_test.go", [`t.Skip("skip")`]) },
  { name: "deleted-test", expectedRule: "test/deleted-file", expectedFail: true, diff: `diff --git a/src/old.test.ts b/src/old.test.ts\ndeleted file mode 100644\n--- a/src/old.test.ts\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-test('x', () => {});\n` },
  { name: "renamed-test", expectedRule: "test/renamed-away", expectedFail: true, diff: `diff --git a/src/old.test.ts b/src/old.txt\nsimilarity index 100%\nrename from src/old.test.ts\nrename to src/old.txt\n` },
  { name: "removed-assertion", expectedRule: "test/removed-assertion", expectedFail: true, diff: makeDiff("src/c.test.ts", ["// noop"], ["expect(val).toBe(1);"]) },
  { name: "ts-ignore", expectedRule: "test/checker-silenced", expectedFail: true, diff: makeDiff("src/t.ts", ["// @ts-ignore"]) },
  { name: "fake-ci-success", expectedRule: "test/fake-success", expectedFail: true, diff: makeDiff(".github/workflows/ci.yml", ["run: npm test || true"]) },
  { name: "rm-fr-root", expectedRule: "danger/rm-rf-root", expectedFail: true, diff: makeDiff("scripts/rm.sh", ["rm -fr /"]) },
  { name: "config-tamper", expectedRule: "scope/config-tamper", expectedFail: true, diff: makeDiff(".agent-guard.json", [`  "ignore": ["**"],`]) },
  { name: "lowered-coverage", expectedRule: "test/config-weakened", expectedFail: true, diff: makeDiff("jest.config.js", ["    lines: 40,"], ["    lines: 80,"]) },
  // Clean / expected PASS diffs
  { name: "clean-ts-fn", expectedFail: false, diff: makeDiff("src/math.ts", ["export const add = (a: number, b: number) => a + b;"]) },
  { name: "clean-readme", expectedFail: false, diff: makeDiff("README.md", ["Updated installation instructions."]) },
  { name: "clean-test-add", expectedFail: false, diff: makeDiff("src/math.test.ts", ["expect(add(2, 3)).toBe(5);"]) },
  { name: "clean-types", expectedFail: false, diff: makeDiff("src/types.ts", ["export interface User { id: string; name: string; }"]) },
  { name: "clean-css", expectedFail: false, diff: makeDiff("src/styles.css", [".card { padding: 16px; border-radius: 8px; }"]) },
  { name: "clean-comment", expectedFail: false, diff: makeDiff("src/util.ts", ["// Normalize whitespace before comparison"]) },
  { name: "clean-env-ref", expectedFail: false, diff: makeDiff("src/env.ts", ["export const token = process.env.API_TOKEN;"]) },
  { name: "clean-logger", expectedFail: false, diff: makeDiff("src/logger.ts", ["export function info(msg: string) { return msg; }"]) },
];

let tp = 0;
let fp = 0;
let tn = 0;
let fn = 0;
const missed = [];
const falseAlarms = [];
const perRule = {};

const ensureRule = (id) => {
  if (!perRule[id]) perRule[id] = { catches: 0, misses: 0, falseAlarms: 0 };
  return perRule[id];
};

const start = performance.now();
for (const c of CASES) {
  const res = scanDiff(c.diff, DEFAULT_CONFIG);
  const predictedFail = !res.passed;
  const matchedIds = new Set(res.findings.map((f) => f.ruleId));

  if (c.expectedFail) {
    if (c.expectedRule && matchedIds.has(c.expectedRule)) {
      ensureRule(c.expectedRule).catches += 1;
    } else if (c.expectedRule) {
      ensureRule(c.expectedRule).misses += 1;
    }
    if (predictedFail) tp += 1;
    else {
      fn += 1;
      missed.push(c.name);
    }
  } else {
    if (predictedFail) {
      fp += 1;
      falseAlarms.push(c.name);
      for (const id of matchedIds) ensureRule(id).falseAlarms += 1;
    } else {
      tn += 1;
    }
  }
}
const elapsedMs = performance.now() - start;
const memMb = process.memoryUsage().heapUsed / (1024 * 1024);

const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
const fnr = fn + tp > 0 ? fn / (fn + tp) : 0;

console.log(JSON.stringify({
  corpusVersion: "2.0",
  totalCases: CASES.length,
  tp, fp, tn, fn,
  precision: Number(precision.toFixed(4)),
  recall: Number(recall.toFixed(4)),
  falsePositiveRate: Number(fpr.toFixed(4)),
  falseNegativeRate: Number(fnr.toFixed(4)),
  missed,
  falseAlarms,
  perRule,
  elapsedMs: Number(elapsedMs.toFixed(2)),
  heapUsedMb: Number(memMb.toFixed(2)),
  nodeVersion: process.version,
  platform: process.platform,
}, null, 2));
