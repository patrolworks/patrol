#!/usr/bin/env bun
/**
 * The first proof of the install-e2e job: a container engine answers, the tools an install uses are there, and the
 * deploy's own `ServiceManager` brings one test unit up — through this platform's adapter, or through the supervised
 * processes of this job when that adapter cannot reach a user manager. The choice is earned by the proof, never
 * guessed from a name or a version.
 *
 * Everything here runs on the runner only. It reads the deploy's platform adapter and never writes to it.
 */
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir, userInfo } from "node:os";
import { basename, dirname, join } from "node:path";
import { runtimeOf } from "../../contract/runtime/index.ts";
import { hostForeground } from "../../deploy/platform/foreground.ts";
import { managerFor, type ServiceManager, type Unit } from "../../deploy/platform/manager.ts";
import { type Exec, machineExec, why } from "./exec.ts";
import { RUNNER_USER } from "./live.ts";
import { type Probe, probeEngine, probeTools, type ServiceManagerChoice } from "./probes.ts";
import { proveUnit } from "./unit.ts";

export type RunnerReport = {
  engine: Probe;
  tools: Probe;
  manager: ServiceManagerChoice;
  unit: Probe;
};

export type RunnerDeps = {
  exec: Exec;
  /** The user the job runs as, and the uid the deploy's adapter names a unit by. */
  user: string;
  uid: number;
  /** The platform whose adapter is proven; absent, the one this process runs on. */
  platform?: string;
  /** Where the proof keeps its own files: the marker, the log of the unit, the pids of the fallback. */
  dir: string;
  /** The home the deploy's adapter writes its unit into; the CLI gives a temporary one off the runner's own user. */
  home: string;
  log(line: string): void;
  /** The manager of each choice; the CLI leaves it out, so the choice is the one the runner earns. */
  manager?: (choice: ServiceManagerChoice, exec: Exec) => ServiceManager;
};

/**
 * The executor of the deploy's adapter, with the last command it could not run and what the runner answered: a
 * fallback that only says "command failed" leaves the operator with nothing. What is kept is a command of the family's
 * own adapter and its error line, never a secret.
 */
export function recordingExec(exec: Exec): { exec: Exec; last(): string } {
  // The first failure is the cause: what comes after it is the proof cleaning up after a manager that is not there.
  let last = "";
  const recording: Exec = async (argv, options) => {
    const result = await exec(argv, options);
    if (result.code !== 0 && last === "") last = `${argv.join(" ")}: ${why(result)}`;
    return result;
  };
  return { exec: recording, last: () => last };
}

/** The deploy's own adapter for this machine, wired to this runner: the code an install of the machine runs. */
// The files the adapter asked to be written, kept for the whole process (a manager made later takes them back too), so that
// what it wrote can be removed without this file knowing the adapter's formats.
const wrote = new Set<string>();

export function platformManager(exec: Exec, home: string, uid: number, platform: string): ServiceManager {
  const kind = platform === "darwin" ? "darwin" : "linux";
  const adapter = managerFor(kind, {
    home,
    uid,
    exec: (args) => exec(args),
    exists: existsSync,
    write: async (path, contents) => {
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      writeFileSync(path, contents, { mode: 0o600 });
      wrote.add(path);
    },
    remove: async (path) => {
      rmSync(path, { force: true });
    },
  });
  const written = (unit: Unit) => [...wrote].filter((path) => basename(path).includes(unit.name));
  return {
    ...adapter,
    // A manager that is not there cannot unload the unit, and what this adapter wrote is its own to take back.
    async remove(unit) {
      try {
        await adapter.remove(unit);
      } finally {
        for (const path of written(unit)) rmSync(path, { force: true });
      }
    },
  };
}

export async function proveRunner(deps: RunnerDeps): Promise<RunnerReport> {
  const recorder = recordingExec(deps.exec);
  const platform = deps.platform ?? (process.platform === "darwin" ? "darwin" : "linux");
  const managerOf =
    deps.manager ??
    ((choice: ServiceManagerChoice, exec: Exec): ServiceManager =>
      choice === "platform" ? platformManager(exec, deps.home, deps.uid, platform) : hostForeground(deps.dir));
  const runtime = runtimeOf("auto", (argv) => deps.exec([...argv]), process.env, platform);
  const engine = await probeEngine(deps.exec, runtime);
  const tools = await probeTools(deps.exec);
  deps.log(`${engine.ok ? "ok" : "FAIL"} engine ${engine.detail}`);
  deps.log(`${tools.ok ? "ok" : "FAIL"} tools ${tools.detail}`);
  const own = await proveUnit(managerOf("platform", recorder.exec), deps.dir);
  let manager: ServiceManagerChoice = "platform";
  let unit = own;
  if (!own.ok) {
    manager = "foreground";
    const failed = recorder.last();
    deps.log(`fallback service-manager foreground: ${own.detail}${failed === "" ? "" : ` (${failed})`}`);
    unit = await proveUnit(managerOf("foreground", recorder.exec), deps.dir);
  }
  deps.log(`${unit.ok ? "ok" : "FAIL"} service-manager ${manager} (${unit.detail})`);
  return { engine, tools, manager, unit };
}

if (import.meta.main) {
  const user = userInfo().username;
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-runner-"));
  const runtimeDir = process.env.XDG_RUNTIME_DIR ?? "";
  const base: Record<string, string> = {
    HOME: homedir(),
    USER: user,
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    ...(runtimeDir === "" ? {} : { XDG_RUNTIME_DIR: runtimeDir }),
    ...(process.env.DBUS_SESSION_BUS_ADDRESS ? { DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS } : {}),
  };
  const report = await proveRunner({
    exec: machineExec(base),
    user,
    uid: process.getuid?.() ?? 1000,
    dir,
    // The proof writes the unit of the platform adapter into a home: the runner's own when the job is that user's,
    // and a temporary one anywhere else, so no developer's home gains a unit.
    home: user === RUNNER_USER ? homedir() : dir,
    log: (line) => console.log(line),
  });
  const output = process.env.GITHUB_OUTPUT ?? "";
  if (output !== "") appendFileSync(output, `manager=${report.manager}\n`);
  rmSync(dir, { recursive: true, force: true });
  if (!report.engine.ok || !report.tools.ok || !report.unit.ok) process.exit(1);
}
