import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { MANIFEST_FILE, readManifest } from "../contract/module/manifest.ts";
import { runtimeOf } from "../contract/runtime/index.ts";
import { parseConfig } from "./config.ts";
import { installedIds } from "./installed.ts";
import { installedPort, unitsFor } from "./lifecycle.ts";
import { type Installed, type MachineDeps, readInstalled } from "./machine.ts";
import { MODULES } from "./plan.ts";
import { serviceManager, serviceName, serviceRef } from "./platform/host.ts";
import { postgres } from "./postgres.ts";

export type HealthProbe = (url: string) => Promise<boolean>;
export type StatusOptions = { probe?: HealthProbe };

const HEALTH_TIMEOUT_MS = 2_000;

async function defaultProbe(url: string): Promise<boolean> {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) });
    return response.ok;
  } catch {
    return false;
  }
}

function shellHealthUrl(deps: MachineDeps): string {
  const config = parseConfig(readFileSync(deps.layout.config, "utf8"), deps.layout.home);
  return `http://127.0.0.1:${config.patrol.shell.port}/health/live`;
}

const formatInstalled = (state: Installed, runtimeNotes: readonly string[]): string => {
  const notes = [...runtimeNotes];
  if (state.previous) notes.push(`previous: ${state.previous}`);
  if (state.attention === "drained") notes.push("attention: drained");
  return `${state.sha} (${notes.join(", ")})`;
};

async function moduleState(
  deps: MachineDeps,
  manager: ReturnType<typeof serviceManager>,
  id: string,
  state: Installed,
): Promise<{ running: boolean; healthUrl: string | null }> {
  const tree = deps.layout.current(id);
  if (!existsSync(join(tree, MANIFEST_FILE))) return { running: false, healthUrl: null };
  const manifest = readManifest(tree);
  const port = state.url ? installedPort(state.url) : manifest.listen.port;
  const units = unitsFor(deps.layout, tree, manifest, port);
  const running = units.length > 0 && (await Promise.all(units.map((unit) => manager.running(unit)))).every(Boolean);
  const healthUrl = state.url ? new URL(manifest.health.ready, state.url).toString() : null;
  return { running, healthUrl };
}

/** Report the shared database and the installed modules, in registry order. */
export async function status(deps: MachineDeps, options: StatusOptions = {}): Promise<string[]> {
  const probe = options.probe ?? defaultProbe;
  const runtime = runtimeOf("auto", (argv) => deps.exec([...argv]), process.env, deps.platform);
  const component = postgres({ runtime, layout: deps.layout });
  const database = await runtime.inspect(component.container);
  const result = [`postgres: ${database?.running ? "running" : "stopped"} (127.0.0.1:${component.port})`];

  const manager = serviceManager(deps);
  const shell = readInstalled(deps.layout.installed("patrol"));
  if (!shell) {
    result.push("shell: not installed");
  } else {
    const running = await manager.running(serviceRef(serviceName(deps.layout, "shell")));
    const runtimeNotes = running
      ? ["running", (await probe(shellHealthUrl(deps))) ? "healthy" : "unhealthy"]
      : ["stopped"];
    result.push(`shell: ${formatInstalled(shell, runtimeNotes)}`);
  }

  const installed = new Set(installedIds(deps.layout));
  const known = MODULES.filter((id) => installed.has(id) && id !== "patrol");
  const unknown = [...installed].filter((id) => !MODULES.includes(id) && id !== "patrol").sort();
  for (const id of [...known, ...unknown]) {
    const state = readInstalled(deps.layout.installed(id));
    if (!state) continue;
    const { running, healthUrl } = await moduleState(deps, manager, id, state);
    const runtimeNotes = running
      ? ["running", healthUrl && (await probe(healthUrl)) ? "healthy" : "unhealthy"]
      : ["stopped"];
    result.push(`${id}: ${formatInstalled(state, runtimeNotes)}`);
  }
  return result;
}
