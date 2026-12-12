import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { installationSnapshot } from "./snapshot.ts";

test("the installation snapshot detects content and symlink changes but ignores logs", () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-snapshot-"));
  const log = join(home, ".patrol/logs/service.log");
  const config = join(home, ".config/patrol/sample.yaml");
  const current = join(home, ".patrol/current");
  mkdirSync(join(home, ".patrol/logs"), { recursive: true });
  mkdirSync(join(home, ".config/patrol"), { recursive: true });
  writeFileSync(log, "first");
  writeFileSync(config, "a");
  symlinkSync("one", current);

  // A log is written all the time: it is not part of the installation.
  const before = installationSnapshot(home);
  writeFileSync(log, "second");
  expect(installationSnapshot(home)).toBe(before);

  // A configuration file is.
  writeFileSync(config, "b");
  const afterContent = installationSnapshot(home);
  expect(afterContent).not.toBe(before);

  // A link that points elsewhere is a change of its own: the target is what the install runs.
  rmSync(current);
  symlinkSync("two", current);
  const afterTarget = installationSnapshot(home);
  expect(afterTarget).not.toBe(afterContent);

  // A link replaced by a file is a change too, even with the same name and the same text.
  rmSync(current);
  writeFileSync(current, "two");
  expect(installationSnapshot(home)).not.toBe(afterTarget);

  // And the same tree twice is the same snapshot: the walk has no order of its own.
  expect(installationSnapshot(home)).toBe(installationSnapshot(home));
});
