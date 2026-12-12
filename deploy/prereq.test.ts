/** The machine before an installation: the tools, a container runtime that answers, and the two ports of the base. */
import { expect, test } from "bun:test";
import { readFileSync, rmSync } from "node:fs";
import { parseConfig } from "./config.ts";
import { prerequisites } from "./prereq.ts";
import { fakeMachine, fakePatrolConfig, NEW } from "./support.ts";

const patrolConfig = (m: ReturnType<typeof fakeMachine>) =>
  parseConfig(readFileSync(m.at.config, "utf8"), m.home).patrol;

/** The engine's own answer for a container that is up, as `parseInspect` reads it. */
const running = (name: string): { out: string } => ({
  out: JSON.stringify([
    { name, status: { state: "running" }, configuration: { labels: { "patrol.prefix": "patrol" } } },
  ]),
});

const found = (list: { id: string; ok: boolean; title: string; detail: string }[], id: string) => {
  const item = list.find((entry) => entry.id === id);
  if (!item) throw new Error(`${id} was not checked`);
  return item;
};

test("a machine with the tools, a runtime and two free ports is ready", async () => {
  const m = fakeMachine();
  const checked = await prerequisites(m.deps, patrolConfig(m));
  expect(checked.map((item) => [item.id, item.ok])).toEqual([
    ["tool:bun", true],
    ["tool:git", true],
    ["runtime:container", true],
    ["port:postgres", true],
    ["port:shell", true],
  ]);
  // Nothing is checked twice and every answer says what proved it.
  expect(checked.every((item) => item.detail !== "")).toBe(true);
  expect(checked.map((item) => item.title).every((title) => title.length > 0)).toBe(true);
});

test("a tool that does not answer is named", async () => {
  const m = fakeMachine((line) => (line === "bun --version" ? { code: 127, err: "command not found" } : undefined));
  const bun = found(await prerequisites(m.deps, patrolConfig(m)), "tool:bun");
  expect(bun.ok).toBe(false);
  expect(bun.detail).toContain("bun");
});

test("a container runtime that is missing, or there but silent, is named", async () => {
  const missing = fakeMachine((line) => (line.includes("command -v") ? { code: 1 } : undefined));
  const absent = found(await prerequisites(missing.deps, patrolConfig(missing)), "runtime:container");
  expect(absent.ok).toBe(false);
  expect(absent.detail).toContain("container");

  // The engine is installed and its daemon is not up: `inspect` fails with something else than an absence.
  const down = fakeMachine((line) =>
    /^(container|docker) inspect /.test(line) ? { code: 1, err: "cannot connect to the engine" } : undefined,
  );
  const silent = found(await prerequisites(down.deps, patrolConfig(down)), "runtime:container");
  expect(silent.ok).toBe(false);
  expect(silent.detail).toContain("does not answer");
});

test("a port another process holds is reported, with the configuration's own number", async () => {
  const m = fakeMachine();
  const checked = await prerequisites(m.deps, patrolConfig(m), { portInUse: async (port) => port === 5432 });
  const busy = found(checked, "port:postgres");
  expect(busy.ok).toBe(false);
  expect(busy.title).toContain("5432");
  expect(busy.detail).toContain("another process");
  expect(found(checked, "port:shell").ok).toBe(true);

  const chosen = fakeMachine();
  const config = parseConfig(fakePatrolConfig("postgres: { port: 5433 }\n"), chosen.home).patrol;
  const moved = await prerequisites(chosen.deps, config, { portInUse: async (port) => port === 5433 });
  expect(found(moved, "port:postgres").ok).toBe(false);
  expect(found(moved, "port:postgres").title).toContain("5433");
});

test("a port this installation already holds is its own, not taken", async () => {
  const database = fakeMachine((line) =>
    /^(container|docker) inspect patrol-postgres$/.test(line) ? running("patrol-postgres") : undefined,
  );
  const heldByUs = await prerequisites(database.deps, patrolConfig(database), {
    portInUse: async (port) => port === 5432,
  });
  expect(found(heldByUs, "port:postgres").ok).toBe(true);

  const shell = fakeMachine();
  shell.installed("patrol", NEW);
  const heldByShell = await prerequisites(shell.deps, patrolConfig(shell), {
    portInUse: async (port) => port === 3210,
  });
  expect(found(heldByShell, "port:shell").ok).toBe(true);
});

test("without patrol.yaml the ports of the contract's defaults are the ones checked", async () => {
  const m = fakeMachine();
  rmSync(m.at.config);
  const checked = await prerequisites(m.deps, null, { portInUse: async (port) => port === 5432 });
  expect(found(checked, "port:postgres").ok).toBe(false);
  expect(found(checked, "port:postgres").title).toContain("5432");
  expect(found(checked, "port:shell").title).toContain("3210");
  expect(found(checked, "port:shell").ok).toBe(true);
});
