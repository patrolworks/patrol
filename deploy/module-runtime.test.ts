import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { layout } from "./layout.ts";
import { moduleRuntime } from "./module-runtime.ts";
import type { ServiceManager } from "./platform/manager.ts";

test("manifest runtime runs lifecycle in its own release and configures only its own services", async () => {
  const root = mkdtempSync(join(tmpdir(), "patrol-runtime-"));
  try {
    const tree = join(root, "release");
    mkdirSync(tree);
    const fixture = JSON.parse(readFileSync("contract/module/example.json", "utf8"));
    fixture.lifecycle = { ...fixture.lifecycle, drain: "worker-drain", backup: "worker-backup" };
    writeFileSync(join(tree, "patrol.module.json"), JSON.stringify(fixture));
    const lines: string[] = [];
    const manager: ServiceManager = {
      install: async (u) => {
        lines.push(`unit ${u.name} ${u.env.PATROL_EXAMPLE_PORT}`);
      },
      start: async () => {},
      stop: async () => {},
      restart: async () => {},
      status: async () => "",
      remove: async () => {},
      installed: () => false,
      running: async () => true,
    };
    const runtime = moduleRuntime(
      layout(root),
      async (argv, options) => {
        lines.push(`${argv.join(" ")} ${options?.cwd} ${options?.timeout ?? ""}`);
        return { code: 0, out: "", err: "" };
      },
      manager,
      "example",
    );
    await runtime.drain(tree, true);
    await runtime.backup(tree);
    await runtime.upgrade(tree);
    await runtime.verify(tree);
    await runtime.drain(tree, false);
    expect(lines).toEqual([
      `sh -c worker-drain on ${tree} 600000`,
      `sh -c worker-backup ${tree} `,
      `sh -c bun run upgrade ${tree} `,
      "unit example-example 3100",
      `sh -c bun run verify ${tree} `,
      `sh -c worker-drain off ${tree} 600000`,
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("an upgrade or rollback runs with the module's own units stopped, then starts them again", async () => {
  const root = mkdtempSync(join(tmpdir(), "patrol-runtime-"));
  try {
    const tree = join(root, "release");
    mkdirSync(tree);
    writeFileSync(join(tree, "patrol.module.json"), readFileSync("contract/module/example.json", "utf8"));
    const lines: string[] = [];
    let failNext = false;
    const manager: ServiceManager = {
      install: async (u) => {
        lines.push(`install ${u.name}`);
      },
      start: async () => {},
      stop: async () => {},
      restart: async () => {},
      status: async () => "",
      remove: async (u) => {
        lines.push(`remove ${u.name}`);
      },
      installed: () => true,
      running: async () => true,
    };
    const runtime = moduleRuntime(
      layout(root),
      async (argv) => {
        lines.push(argv.slice(2).join(" "));
        return failNext ? { code: 1, out: "", err: "boom" } : { code: 0, out: "", err: "" };
      },
      manager,
      "example",
    );
    // A supervisor that is still running would recreate what the upgrade replaces, and the two would fight over it.
    await runtime.upgrade(tree);
    await runtime.rollback(tree);
    expect(lines).toEqual([
      "remove example-example",
      "bun run upgrade",
      "install example-example",
      "remove example-example",
      "bun run rollback",
      "install example-example",
    ]);
    lines.length = 0;
    await runtime.install(tree);
    expect(lines).toEqual(["bun run install", "install example-example"]);
    // The units never stay down because the command failed: the release that was there goes on running.
    lines.length = 0;
    failNext = true;
    await expect(runtime.upgrade(tree)).rejects.toThrow("upgrade failed");
    expect(lines).toEqual(["remove example-example", "bun run upgrade", "install example-example"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
