import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { parsePatrolConfig } from "../contract/config/config.ts";
import { parseManifest } from "../contract/module/manifest.ts";
import { PORT_RELEASE_INSTALL_MS, portOwnership, validatePorts } from "./ports.ts";

const manifest = parseManifest(JSON.parse(readFileSync("contract/module/example.json", "utf8")));
const base = {
  version: 1,
  instance: "local",
  namespace: "ci-a",
  postgres: { port: 55441, test_port: 55440 },
  shell: { port: 55442 },
  github: { owner: "team" },
  deploy: { operators: ["alice"] },
  repositories: { "team/repo": { operators: ["alice"] } },
  module_ports: { example: { listen: 55443, endpoints: { ingest: 55444 } } },
};

test("namespaced ports must be explicit, distinct, non-default and available", async () => {
  const parse = (input: unknown) => parsePatrolConfig(input, "/tmp");
  await validatePorts(parse(base), [manifest], async () => false);
  await expect(validatePorts(parse({ ...base, module_ports: {} }), [manifest], async () => false)).rejects.toThrow(
    "module_ports.example.listen",
  );
  await expect(
    validatePorts(parse({ ...base, module_ports: { example: { listen: 55443 } } }), [manifest], async () => false),
  ).rejects.toThrow("ingest");
  await expect(
    validatePorts(parse({ ...base, shell: { port: 55441 } }), [manifest], async () => false),
  ).rejects.toThrow("55441");
  await expect(validatePorts(parse({ ...base, shell: { port: 3210 } }), [manifest], async () => false)).rejects.toThrow(
    "3210",
  );
  await expect(
    validatePorts(
      parse(base),
      [manifest],
      async (port) => port === 55444,
      async () => false,
      { timeoutMs: 0 },
    ),
  ).rejects.toThrow("55444");
});

test("ports name only selected modules and endpoints offered by their manifests", async () => {
  const parse = (module_ports: unknown) => parsePatrolConfig({ ...base, module_ports }, "/tmp");
  await expect(validatePorts(parse({ other: { listen: 55445 } }), [manifest], async () => false)).rejects.toThrow(
    "module_ports.other",
  );
  await expect(
    validatePorts(parse({ example: { listen: 55443, endpoints: { typo: 55444 } } }), [manifest], async () => false),
  ).rejects.toThrow("typo");
});

test("an occupied port is accepted only for the same recorded key, namespace and a live owner", async () => {
  const record = { version: 1 as const, namespace: "ci-a", values: { "shell.port": 55442 } };
  expect(await portOwnership(record, "ci-a", "shell.port", 55442, async () => true)).toBe(true);
  expect(await portOwnership(record, "ci-b", "shell.port", 55442, async () => true)).toBe(false);
  expect(await portOwnership(record, "ci-a", "shell.port", 55443, async () => true)).toBe(false);
  expect(await portOwnership(record, "ci-a", "postgres.port", 55442, async () => true)).toBe(false);
  expect(await portOwnership(record, "ci-a", "shell.port", 55442, async () => false)).toBe(false);
});

test("a busy port needs matching ownership, and a changed port is checked again", async () => {
  const config = parsePatrolConfig(base, "/tmp");
  const record = { version: 1 as const, namespace: "ci-a", values: { "shell.port": 55442 } };
  const busy = async (value: number) => value === 55442;
  const owner = async (key: string, value: number) => portOwnership(record, "ci-a", key, value, async () => true);
  await validatePorts(config, [manifest], busy, owner);
  await expect(validatePorts(config, [manifest], busy, async () => false, { timeoutMs: 0 })).rejects.toThrow(
    "shell.port",
  );
  const changed = parsePatrolConfig({ ...base, shell: { port: 55448 } }, "/tmp");
  await validatePorts(changed, [manifest], async (value) => value === 55442, owner);
  await expect(
    validatePorts(changed, [manifest], async (value) => value === 55448, owner, { timeoutMs: 0 }),
  ).rejects.toThrow("55448");
});

test("a port released while the installation waits passes; one still held fails with the key and the holder", async () => {
  const config = parsePatrolConfig(base, "/tmp");
  const clock = { now: 0, probes: 0 };
  const release = {
    timeoutMs: PORT_RELEASE_INSTALL_MS,
    pauseMs: 500,
    now: () => clock.now,
    sleep: async (ms: number) => {
      clock.now += ms;
    },
  };
  const freed = async (port: number) => {
    if (port !== 55444) return false;
    clock.probes += 1;
    return clock.probes <= 2;
  };
  await validatePorts(config, [manifest], freed, async () => false, release);
  expect(clock.probes).toBe(3);

  clock.probes = 0;
  clock.now = 0;
  const failure = await validatePorts(
    config,
    [manifest],
    async (port) => port === 55444,
    async () => false,
    {
      ...release,
      describe: async (key) => `the record of tracepatrol (${key})`,
    },
  ).catch((error: Error) => error);
  if (!(failure instanceof Error)) throw new Error("a port that never freed passed");
  expect(failure.message).toContain("module_ports.example.endpoints.ingest: port 55444 is still in use");
  expect(failure.message).toContain("the record of tracepatrol");
  expect(failure.message).toContain("after 10s");
});

test("changing a recorded port is rejected before any side effects", async () => {
  const { assertUnchangedPorts } = await import("./ports.ts");
  const record = { version: 1 as const, namespace: "ci-a", values: { "postgres.port": 55441, "shell.port": 55442 } };
  expect(() => assertUnchangedPorts(record, "ci-a", { "postgres.port": 55441, "shell.port": 55442 })).not.toThrow();
  expect(() => assertUnchangedPorts(record, "ci-a", { "postgres.port": 55450 })).toThrow(
    "postgres.port: registered 55441, requested 55450",
  );
  expect(() => assertUnchangedPorts(record, "ci-b", { "postgres.port": 55441 })).toThrow("namespace");
});

test("changing an installed port fails before the deploy performs an action", async () => {
  const { writeFileSync, readFileSync } = await import("node:fs");
  const { fakeMachine, fakePatrolConfig } = await import("./support.ts");
  const { writeInstalled } = await import("./machine.ts");
  const { firstInstall } = await import("./install.ts");
  const m = fakeMachine();
  writeFileSync(
    m.at.config,
    fakePatrolConfig("namespace: ci-a\npostgres: {port: 55441, test_port: 55440}\nshell: {port: 55448}\n"),
  );
  writeInstalled(m.at.installed("patrol"), {
    sha: "a".repeat(40),
    previous: null,
    ports: {
      version: 1,
      namespace: "ci-a",
      values: { "postgres.port": 55441, "postgres.test_port": 55440, "shell.port": 55442 },
    },
  });
  const original = readFileSync(m.at.installed("patrol"), "utf8");
  await expect(firstInstall(m.deps, "/usr/bin/bun")).rejects.toThrow("shell.port: registered 55442, requested 55448");
  expect(m.calls).toEqual([]);
  expect(readFileSync(m.at.installed("patrol"), "utf8")).toBe(original);
});

test("the module gets the declared port values without changing configure JSON", async () => {
  const { modulePortEnv } = await import("./ports.ts");
  const config = parsePatrolConfig(base, "/tmp");
  expect(modulePortEnv(config, "example")).toEqual({
    PATROL_NAMESPACE: "ci-a",
    PATROL_LISTEN_PORT: "55443",
    PATROL_ENDPOINT_INGEST: "55444",
  });
});
