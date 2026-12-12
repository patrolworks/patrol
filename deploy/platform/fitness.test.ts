import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** The words that belong to one platform: they live in the adapters here and nowhere else in the repository. */
const terms = /launchctl|systemctl|plist/i;

test("platform commands and file formats stay inside platform adapters", () => {
  const root = join(import.meta.dir, "..", "..");
  const listed = spawnSync("git", ["ls-files"], { cwd: root });
  expect(listed.status).toBe(0);
  const violations: string[] = [];
  for (const path of listed.stdout.toString().split("\n")) {
    if (!/\.(ts|tsx|sh|js)$/.test(path) || path.includes("node_modules/")) continue;
    if (path.startsWith("deploy/platform/")) continue;
    if (terms.test(readFileSync(join(root, path), "utf8"))) violations.push(path);
  }
  expect(violations.sort()).toEqual([]);
});
