import { expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { resumeAfterInterruption } from "./resume.ts";
import { fakeMachine, OLD } from "./support.ts";

test("an interrupted deploy resumes its own module and records a failure", async () => {
  const m = fakeMachine((line) => (line.includes("worker-drain off") ? { code: 1 } : undefined));
  m.installed("example", OLD);
  const fixture = JSON.parse(readFileSync("contract/module/example.json", "utf8"));
  fixture.lifecycle.drain = "worker-drain";
  writeFileSync(join(m.release("example", OLD), "patrol.module.json"), JSON.stringify(fixture));
  await expect(resumeAfterInterruption(m.deps, "example")).rejects.toThrow("attention: drained");
  expect(JSON.parse(readFileSync(m.at.installed("example"), "utf8")).attention).toBe("drained");
  m.deps.exec = async () => ({ code: 0, out: "", err: "" });
  await resumeAfterInterruption(m.deps, "example");
  expect(JSON.parse(readFileSync(m.at.installed("example"), "utf8")).attention).toBeUndefined();
});
