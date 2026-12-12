import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ContainerInfo, ContainerRuntime, ResourceInfo } from "../contract/runtime/index.ts";
import { dbTest } from "./db.ts";
import { layout } from "./layout.ts";
import { postgres } from "./postgres.ts";
import { fakePatrolConfig } from "./support.ts";

function fakeRuntime(kind: "apple" | "docker") {
  const containers = new Map<string, ContainerInfo>();
  const networks = new Map<string, ResourceInfo>();
  const volumes = new Map<string, ResourceInfo>();
  const runtime: ContainerRuntime = {
    kind,
    cli: "fake",
    async image() {},
    async network(name, options) {
      networks.set(name, { name, labels: options?.labels ?? {} });
    },
    async volume(name, options) {
      volumes.set(name, { name, labels: options?.labels ?? {} });
    },
    async inspectNetwork(name) {
      return networks.get(name) ?? null;
    },
    async inspectVolume(name) {
      return volumes.get(name) ?? null;
    },
    async run(spec) {
      containers.set(spec.name, { name: spec.name, labels: spec.labels ?? {}, running: true, address: null });
    },
    async exec() {
      return { code: 0, out: "", err: "" };
    },
    async imageRemove() {},
    async volumeRemove() {},
    async build() {},
    async logs() {
      return { code: 0, out: "", err: "" };
    },
    async start(name) {
      const item = containers.get(name);
      if (item) item.running = true;
    },
    async stop(name) {
      const item = containers.get(name);
      if (item) item.running = false;
    },
    async inspect(name) {
      return containers.get(name) ?? null;
    },
    async remove(name) {
      containers.delete(name);
    },
  };
  return { runtime, containers, networks, volumes };
}

for (const kind of ["apple", "docker"] as const)
  test(`${kind}: isolated databases and removing one test database leaves the other intact`, async () => {
    const root = mkdtempSync(join(tmpdir(), "patrol-isolation-"));
    try {
      const { runtime, containers, networks, volumes } = fakeRuntime(kind);
      for (const [id, base] of [
        ["ci-a", 55000],
        ["ci-b", 55100],
      ] as const) {
        const at = layout(join(root, id));
        mkdirSync(at.configDir, { recursive: true });
        mkdirSync(at.root, { recursive: true });
        writeFileSync(
          at.config,
          fakePatrolConfig(
            `namespace: ${id}\npostgres: {port: ${base}, test_port: ${base + 1}}\nshell: {port: ${base + 2}}\n`,
          ),
        );
        await postgres({ runtime, layout: at, portInUse: async () => false }).install();
        await dbTest(["up"], { runtime, layout: at, say: () => {} });
      }
      await dbTest(["down"], { runtime, layout: layout(join(root, "ci-b")), say: () => {} });
      expect(containers.has("ci-a-postgres")).toBe(true);
      expect(containers.has("ci-a-db-test")).toBe(true);
      expect(containers.has("ci-b-db-test")).toBe(false);
      expect(volumes.has("ci-a_postgres")).toBe(true);
      expect(networks.has("ci-a")).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

test("two default homes never take each other's disposable database", async () => {
  const root = mkdtempSync(join(tmpdir(), "patrol-isolation-default-"));
  try {
    const { runtime, containers } = fakeRuntime("docker");
    const a = layout(join(root, "a"));
    const b = layout(join(root, "b"));
    for (const at of [a, b]) {
      mkdirSync(at.configDir, { recursive: true });
      mkdirSync(at.root, { recursive: true });
    }
    await dbTest(["up"], { runtime, layout: a, say: () => {}, portInUse: async () => false });
    // The name is the family's default one, but the label is this home's: the other home refuses it instead of removing it.
    await expect(dbTest(["down"], { runtime, layout: b, say: () => {}, portInUse: async () => false })).rejects.toThrow(
      "is not part of this installation",
    );
    expect(containers.get("patrol-db-test")?.running).toBe(true);
    await dbTest(["down"], { runtime, layout: a, say: () => {}, portInUse: async () => false });
    expect(containers.has("patrol-db-test")).toBe(false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
