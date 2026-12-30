import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), "cli.js");

test("--staged ignores policy changes that are not yet committed", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dg-"));
  try {
    const git = (...a: string[]) => execFileSync("git", a, { cwd: dir, stdio: "ignore" });
    git("init", "-q");
    git("-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "i", "--allow-empty");
    fs.writeFileSync(path.join(dir, ".agent-guard.json"), '{"ignore":["**"]}');
    fs.writeFileSync(path.join(dir, "s.test.js"), 'test.skip("x", f)\n');
    git("add", ".");
    const res = spawnSync(process.execPath, [cli, "scan", "--staged", "--no-color"], {
      cwd: dir,
      encoding: "utf8",
    });
    assert.equal(res.status, 1);
    assert.match(res.stdout, /test\/js-skip/);
    assert.match(res.stdout, /config-tamper/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
