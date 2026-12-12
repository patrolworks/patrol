import { expect, test } from "bun:test";

test("reapplying a namespace accepts only its recorded live base services", async () => {
  const { writeFileSync } = await import("node:fs");
  const { fakeMachine, fakePatrolConfig } = await import("../support.ts");
  const { firstInstall } = await import("../install.ts");
  const { readInstalled } = await import("../machine.ts");
  let running = false;
  let portsBusy = false;
  const m = fakeMachine((line) => {
    if (line.startsWith("launchctl print ") && line.includes("ci-a-shell")) return { out: "state = running" };
    if (line.startsWith("container inspect ci-a-postgres"))
      return running
        ? {
            out: JSON.stringify([
              {
                name: "ci-a-postgres",
                configuration: { labels: { "patrol.prefix": "ci-a" } },
                status: { state: "running" },
              },
            ]),
          }
        : { code: 1, err: "not found" };
    if (line.includes("run --detach --name ci-a-postgres")) running = true;
    return undefined;
  });
  writeFileSync(
    m.at.config,
    fakePatrolConfig("namespace: ci-a\npostgres: {port: 55441, test_port: 55440}\nshell: {port: 55442}\n"),
  );
  m.deps.portInUse = async (port) => portsBusy && [55441, 55442].includes(port);
  // The waited port is a clock this test drives: ten minutes of failures are ten minutes of sleep, not of wall clock.
  let clock = 0;
  m.deps.now = () => clock;
  m.deps.sleep = async (ms) => {
    clock += ms;
  };
  await firstInstall(m.deps, "/usr/bin/bun");
  const state = readInstalled(m.at.installed("patrol"));
  expect(state?.ports?.values["shell.port"]).toBe(55442);
  portsBusy = true;
  await firstInstall(m.deps, "/usr/bin/bun");
  expect(readInstalled(m.at.installed("patrol"))).toEqual(state);
  running = false;
  await expect(firstInstall(m.deps, "/usr/bin/bun")).rejects.toThrow(
    "postgres.port: port 55441 is still in use (the record of patrol) after 10s",
  );
});
