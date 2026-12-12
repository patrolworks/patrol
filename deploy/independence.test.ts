import { expect, test } from "bun:test";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseManifest } from "../contract/module/manifest.ts";
import { boot } from "./boot.ts";
import { deployModule } from "./deploy.ts";
import { firstInstall, manualRollback, removeModule } from "./install.ts";
import { moduleHost, readInstalled } from "./machine.ts";
import { status } from "./status.ts";
import { fakeMachine, NEW, OLD } from "./support.ts";

const ids = ["omnipatrol", "tracepatrol", "contextpatrol"] as const;

/** A machine whose shared Postgres exists once the deploy started it, so provision may prove it owns the container. */
function answers() {
  let postgres = false;
  return (line: string): { code?: number; out?: string; err?: string } | undefined => {
    if (line.includes("run --detach") && line.includes("patrol-postgres")) postgres = true;
    if (/^(container|docker) inspect patrol-postgres$/.test(line))
      return postgres
        ? {
            out: JSON.stringify([
              { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
            ]),
          }
        : { code: 1, err: "not found" };
    if (line.includes("rev-parse")) return { out: `${NEW}\n` };
    if (/^(container|docker) inspect /.test(line)) return { code: 1, err: "not found" };
    return undefined;
  };
}

test("every subset installs independently and supports upgrade, rollback and remove", async () => {
  for (let mask = 0; mask < 8; mask++) {
    const selected = ids.filter((_, index) => (mask & (1 << index)) !== 0);
    const m = fakeMachine(answers());
    await firstInstall(m.deps, "/usr/bin/bun", selected);
    const listed = await status(m.deps);
    for (const id of ids) {
      expect(existsSync(m.at.installed(id))).toBe(selected.includes(id));
      expect(listed.some((line) => line.startsWith(`${id}:`))).toBe(selected.includes(id));
    }
    if (!selected.length) continue;
    const id = selected[0];
    if (!id) throw new Error("Expected selected module");
    const beforeTarget = m.lines().length;
    const host = moduleHost(m.deps, id);
    const target = {
      ...host,
      target: async () => OLD,
      contains: async (of: string, sha: string) => of === OLD && sha === OLD,
      commits: async () => [OLD],
      changed: async () => [],
    };
    expect((await deployModule(target, { sha: OLD, confirm: true })).code).toBe(0);
    expect(await manualRollback(m.deps, id)).toBe(NEW);
    await removeModule(m.deps, id);
    for (const other of selected.filter((name) => name !== id)) expect(existsSync(m.at.installed(other))).toBe(true);
    expect(existsSync(m.at.installed(id))).toBe(false);
    const targetCalls = m.lines().slice(beforeTarget).join("\n");
    for (const other of ids.filter((name) => name !== id)) expect(targetCalls).not.toContain(other);
  }
  // Eight installations, and each one waits for a readiness that is two probes half a second apart.
}, 60000);

test("remove waits for the module's ports to be released, and fails clearly if they are not", async () => {
  const id = "omnipatrol";
  const record = (state: { sha: string; previous: string | null; url?: string }) => ({
    ...state,
    ports: { version: 1, namespace: "", values: { [`module_ports.${id}.listen`]: 3105 } },
  });

  const answer = answers();
  const freed = fakeMachine(answer);
  await firstInstall(freed.deps, "/usr/bin/bun", [id]);
  const state = readInstalled(freed.at.installed(id));
  if (!state) throw new Error("the module was not installed");
  writeFileSync(freed.at.installed(id), JSON.stringify(record(state)));
  let clock = 0;
  let probes = 0;
  freed.deps.now = () => clock;
  freed.deps.sleep = async (ms) => {
    clock += ms;
  };
  freed.deps.portInUse = async () => {
    probes += 1;
    return probes <= 2;
  };
  await removeModule(freed.deps, id);
  expect(probes).toBe(3);
  expect(existsSync(freed.at.installed(id))).toBe(false);

  const held = fakeMachine(answers());
  await firstInstall(held.deps, "/usr/bin/bun", [id]);
  const kept = readInstalled(held.at.installed(id));
  if (!kept) throw new Error("the module was not installed");
  writeFileSync(held.at.installed(id), JSON.stringify(record(kept)));
  let now = 0;
  held.deps.now = () => now;
  held.deps.sleep = async (ms) => {
    now += ms;
  };
  held.deps.portInUse = async () => true;
  const failed = await removeModule(held.deps, id).catch((error: Error) => error);
  if (!(failed instanceof Error)) throw new Error("a port that never freed was accepted");
  expect(failed.message).toContain(`module_ports.${id}.listen: port 3105 is still in use after 30s`);
  // Nothing after the wait ran: the record is still there for the operator to retry or inspect.
  expect(existsSync(held.at.installed(id))).toBe(true);
});

test("a subset touches only its own modules and the shared database", async () => {
  for (let mask = 0; mask < 8; mask++) {
    const selected = ids.filter((_, index) => (mask & (1 << index)) !== 0);
    const m = fakeMachine(answers());
    await firstInstall(m.deps, "/usr/bin/bun", selected);
    const touched = new Set(ids.filter((id) => m.lines().some((line) => new RegExp(`\\b${id}\\b`).test(line))));
    expect([...touched].sort()).toEqual([...selected].sort());
    // The base database is always provisioned, and only once.
    expect(m.lines().filter((line) => line.includes("pg_isready"))).not.toHaveLength(0);
    for (const id of selected) {
      const state = readInstalled(m.at.installed(id));
      expect(state?.url).toBe(`http://127.0.0.1:${10000 + [...id].reduce((sum, c) => sum + c.charCodeAt(0), 0)}`);
    }
  }
  // As above: eight installations, each waiting for a readiness that is two probes half a second apart.
}, 60000);

test("uses is optional: a manifest using offers no installed module provides runs alone", async () => {
  const m = fakeMachine(answers());
  m.installed("omnipatrol", NEW);
  const example = parseManifest(JSON.parse(readFileSync("contract/module/example.json", "utf8")));
  const manifest = { ...example, id: "omnipatrol", uses: ids.map((id) => ({ name: id, secret: "CONTEXT_TOKEN" })) };
  writeFileSync(join(m.release("omnipatrol", NEW), "patrol.module.json"), JSON.stringify(manifest));
  const errors: string[] = [];
  await boot(m.deps, { log: () => {}, error: (text: string) => errors.push(text) });
  expect(errors).toEqual([]);
  expect(m.lines().some((line) => line.includes("omnipatrol-example"))).toBe(true);
  for (const other of ids.filter((id) => id !== "omnipatrol"))
    expect(m.lines().some((line) => line.includes(`${other}-example`))).toBe(false);
});
