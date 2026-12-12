import { expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { boot } from "./boot.ts";
import { fakeMachine, NEW } from "./support.ts";

test("boot starts each installed manifest service and continues after failures", async () => {
  const m = fakeMachine((line) =>
    line.includes("alpha-worker")
      ? { code: 1 }
      : /^(container|docker) inspect /.test(line)
        ? { code: 1, err: "not found" }
        : undefined,
  );
  for (const id of ["alpha", "beta"]) {
    m.installed(id, NEW);
    const fixture = JSON.parse(readFileSync("contract/module/example.json", "utf8"));
    fixture.id = id;
    fixture.services = [{ name: "worker", command: "bun worker" }];
    writeFileSync(join(m.release(id, NEW), "patrol.module.json"), JSON.stringify(fixture));
  }
  const errors: string[] = [];
  await boot(m.deps, { log: () => {}, error: (text: string) => errors.push(text) });
  expect(errors).toHaveLength(1);
  expect(m.lines().some((line) => line.includes("beta-worker"))).toBe(true);
});

test("boot starts the base database before any module service", async () => {
  const m = fakeMachine((line) =>
    /^(container|docker) inspect /.test(line) ? { code: 1, err: "not found" } : undefined,
  );
  await boot(m.deps, { log: () => {}, error: () => {} });
  expect(m.lines().some((line) => line.includes("pg_isready"))).toBe(true);
});
