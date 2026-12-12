/**
 * The unit that proves the chosen service manager: it writes a marker where the job can read it and stays up until the
 * proof takes it down. Nothing of it is a module: it only shows that a unit of the deploy comes up on this runner.
 */
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import type { ServiceManager, Unit } from "../../deploy/platform/manager.ts";
import type { Probe } from "./probes.ts";

export const PROBE_UNIT = "install-e2e-probe";
export const PROBE_MARKER = "install-e2e-ready";

const MARKER_FILE = "probe.marker";
const WAIT_MS = 60_000;
const INTERVAL_MS = 250;

/** The unit the job brings up; its command has no quote, so `sh -c` receives exactly one command line. */
export function probeUnit(dir: string): Unit {
  return {
    name: PROBE_UNIT,
    command: "/bin/sh",
    args: ["-c", `printf ${PROBE_MARKER} > ${join(dir, MARKER_FILE)}; sleep 300`],
    env: { PATH: "/usr/bin:/bin", HOME: dir },
    workdir: dir,
    keepAlive: false,
    runAtLoad: true,
    logs: join(dir, "probe.log"),
  };
}

export type ProveOptions = { waitMs?: number; sleep?: (ms: number) => Promise<void> };

/** Install, start, wait for the marker, and always take the unit down again: a runner is left as it was found. */
export async function proveUnit(manager: ServiceManager, dir: string, options: ProveOptions = {}): Promise<Probe> {
  const unit = probeUnit(dir);
  const marker = join(dir, MARKER_FILE);
  const waitMs = options.waitMs ?? WAIT_MS;
  const sleep = options.sleep ?? ((ms: number) => Bun.sleep(ms));
  rmSync(marker, { force: true });
  try {
    await manager.install(unit);
    await manager.start(unit);
    const deadline = Date.now() + waitMs;
    while (Date.now() < deadline) {
      if ((await manager.running(unit)) && existsSync(marker) && readFileSync(marker, "utf8") === PROBE_MARKER)
        return { ok: true, detail: `unit ${PROBE_UNIT} active` };
      await sleep(INTERVAL_MS);
    }
    return { ok: false, detail: `unit ${PROBE_UNIT} did not write its marker in ${waitMs} ms` };
  } catch (error) {
    return { ok: false, detail: error instanceof Error ? error.message : String(error) };
  } finally {
    await manager.remove(unit).catch(() => {});
  }
}
