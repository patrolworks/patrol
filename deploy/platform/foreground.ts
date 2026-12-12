/** A private process supervisor for CI environments without a user service manager. */
import { spawn, spawnSync } from "node:child_process";
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ServiceManager, Unit } from "./manager.ts";

/**
 * What a pidfile records: the process, the unit and directory it belongs to, and the supervisor it was started from —
 * the one actually started, not the path of whoever stops it later.
 */
export type ForegroundRecord = {
  pid: number;
  unit: string;
  dir: string;
  started?: string;
  /** The supervisor script the process was started from: in a pinned install, the bootstrap checkout's copy. */
  supervisor?: string;
  /** The unit definition it was started with: `<dir>/<unit>.unit.json`, the same file from any checkout. */
  definition?: string;
};

/** A member of a process group, with the identity that tells it apart from a later process reusing the same pid. */
export type GroupMember = { pid: number; started: string | null };

export type ForegroundDeps = {
  dir: string;
  /** Starts the unit's supervisor from this manager's own copy; the record keeps where it came from. */
  spawn(unit: Unit): { pid: number; supervisor: string };
  /**
   * Whether `pid` is the supervisor this record names, alive: the identity of the process — the supervisor it was
   * started from, the definition file in this state directory and its recorded start time — never merely a live pid. A
   * recycled pid belongs to somebody else, and a signal to it would reach a stranger.
   */
  owns(pid: number, expected: ForegroundRecord): boolean;
  /** The start time `ps` reports for a live process, or null. It is what tells a recycled pid from the recorded one. */
  started(pid: number): string | null;
  /** The members of a process group, other than its leader and any zombie, each with its own start time. */
  members(pgid: number): GroupMember[];
  /** Sends a signal. Throws `ESRCH` when the process is gone and `EPERM` when it may not be signalled. */
  signal(pid: number, signal: "SIGTERM" | "SIGKILL"): void;
  /** What a pid is, from the system's own table: its group, its session when the platform has one, its command line. */
  inspect(pid: number): { pgid: number; sid: number | null; command: string } | null;
  /** Every signal, with what it was and why: a log that says which process a stop touched. */
  log?(line: string): void;
  sleep(ms: number): Promise<void>;
};

/** Leave the supervisor five seconds beyond its own 25-second graceful shutdown budget. */
const STOP_WAIT_ATTEMPTS = 120;

const codeOf = (error: unknown): string =>
  typeof error === "object" && error !== null && "code" in error ? String((error as { code: unknown }).code) : "";

/** The identity of a group member: a pid alone is reused, a pid with its start time is not. */
const identityOf = (member: GroupMember) => `${member.pid}@${member.started ?? "?"}`;

export function foregroundManager(deps: ForegroundDeps): ServiceManager {
  const path = (unit: Unit, kind: string) => {
    if (!/^[a-z][a-z0-9-]*$/.test(unit.name)) throw new Error("Invalid service name");
    return join(deps.dir, `${unit.name}.${kind}`);
  };
  /** The pidfile of this unit, or null when it is not there. A file this manager cannot read is refused, never guessed. */
  const record = (unit: Unit): ForegroundRecord | null => {
    const file = path(unit, "pid");
    if (!existsSync(file)) return null;
    const text = readFileSync(file, "utf8").trim();
    try {
      const found = JSON.parse(text) as Partial<ForegroundRecord>;
      if (found === null || typeof found !== "object" || typeof found.pid !== "number" || found.pid <= 1)
        throw new Error("not a record");
      if (found.unit !== unit.name || found.dir !== deps.dir) return null;
      return {
        pid: found.pid,
        unit: found.unit,
        dir: found.dir,
        ...(typeof found.started === "string" ? { started: found.started } : {}),
        ...(typeof found.supervisor === "string" ? { supervisor: found.supervisor } : {}),
        ...(typeof found.definition === "string" ? { definition: found.definition } : {}),
      };
    } catch {
      // A pidfile that is not a record of this unit is never guessed at: the stop refuses with a diagnosis instead of
      // signalling a process whose identity it cannot prove.
      throw new Error(
        `${unit.name}: ${file} is not a pidfile this manager wrote; remove it if the unit is not running`,
      );
    }
  };
  /** The pidfile: the identity of the supervisor this unit started, and of nothing else. */
  const keep = (unit: Unit, entry: ForegroundRecord) =>
    writeFileSync(path(unit, "pid"), JSON.stringify(entry), { mode: 0o600 });
  const discard = (unit: Unit) => rmSync(path(unit, "pid"), { force: true });
  const owned = (entry: ForegroundRecord) => deps.owns(entry.pid, entry);

  /**
   * One signal, with its three outcomes told apart: sent, gone (the process left between the probe and the signal, which
   * is the state the caller wanted), and refused (which is an error the operator has to see, never a silent skip).
   */
  const signal = (unit: Unit, pid: number, kind: "SIGTERM" | "SIGKILL", reason: string) => {
    const target = deps.inspect(Math.abs(pid));
    deps.log?.(
      `signal ${kind} ${pid} (pgid=${target?.pgid ?? "?"} sid=${target?.sid ?? "?"}) ${reason}: ${target?.command ?? "gone"}`,
    );
    try {
      deps.signal(pid, kind);
      return "sent" as const;
    } catch (error) {
      const code = codeOf(error);
      if (code === "ESRCH") return "gone" as const;
      if (code === "EPERM")
        throw new Error(
          `${unit.name}: not permitted to signal ${pid} (${kind}); check the owner of the process and of ${deps.dir}`,
        );
      throw error;
    }
  };

  return {
    async install(unit) {
      const file = path(unit, "unit.json");
      mkdirSync(deps.dir, { recursive: true, mode: 0o700 });
      if (existsSync(file)) await this.stop(unit);
      writeFileSync(file, `${JSON.stringify(unit)}\n`, { mode: 0o600 });
      if (unit.runAtLoad || unit.interval !== undefined) await this.start(unit);
    },
    async start(unit) {
      const current = record(unit);
      if (current !== null && owned(current)) return;
      if (current !== null) discard(unit);
      const definition = JSON.parse(readFileSync(path(unit, "unit.json"), "utf8")) as Unit;
      if (definition.name !== unit.name) throw new Error("Invalid service definition");
      const { pid, supervisor } = deps.spawn(definition);
      const began = deps.started(pid);
      const entry: ForegroundRecord = {
        pid,
        unit: unit.name,
        dir: deps.dir,
        ...(began ? { started: began } : {}),
        supervisor,
        definition: path(unit, "unit.json"),
      };
      keep(unit, entry);
      for (let i = 0; i < 40; i++) {
        if (owned(entry)) return;
        await deps.sleep(25);
      }
      discard(unit);
      throw new Error(`${unit.name} supervisor did not start`);
    },
    async stop(unit) {
      const entry = record(unit);
      if (entry === null) {
        discard(unit);
        return;
      }
      if (!owned(entry)) {
        // A pid this record names and the manager cannot prove is either gone (a stale record, discarded) or alive and
        // somebody else's (refused, with a diagnosis): a signal or a respawn over it would be a stranger's problem.
        if (deps.started(entry.pid) !== null)
          throw new Error(
            `${unit.name}: ${entry.pid} is alive and is not this unit's supervisor; remove ${path(unit, "pid")} if the unit is not running`,
          );
        deps.log?.(`${unit.name}: the record names ${entry.pid}, which is gone; discarded`);
        discard(unit);
        return;
      }
      // The supervisor was proven ours, and a detached supervisor leads its group. From here on, that group is the one
      // this unit owns, and only it is followed — and only the members seen while the leader was still proven.
      const group = entry.pid;
      // A detached supervisor is the leader of its own group. When it is not, this stop signals the process alone:
      // a negative pid is a group, and the group of a process that is not a leader is somebody else's.
      const leader = deps.inspect(entry.pid);
      const ownGroup = leader !== null && leader.pgid === entry.pid;
      if (!ownGroup)
        deps.log?.(`${unit.name}: ${entry.pid} is not the leader of its own group; only the process is signalled`);
      const observed = new Set<string>();
      const observe = () => {
        for (const member of deps.members(group)) observed.add(identityOf(member));
      };
      observe();
      const term = signal(unit, entry.pid, "SIGTERM", "the unit is being stopped");
      if (term === "sent") {
        // While the leader is still proven, every member seen in its group is part of it: the snapshot grows with the
        // children the shutdown spawns, and stops growing when the leader is gone.
        for (let i = 0; i < STOP_WAIT_ATTEMPTS && owned(entry); i++) {
          observe();
          await deps.sleep(250);
        }
        if (owned(entry)) {
          // A leader that ignores TERM is killed with its group: a SIGKILL to the leader alone leaves what it ran.
          if (ownGroup) signal(unit, -group, "SIGKILL", "the unit's leader ignored TERM");
          else signal(unit, entry.pid, "SIGKILL", "the unit ignored TERM and is not a group leader");
          for (let i = 0; i < 40 && owned(entry); i++) await deps.sleep(250);
          if (owned(entry)) throw new Error(`${unit.name} did not stop`);
        }
      }
      let left = deps.members(group);
      for (let i = 0; i < 40 && left.length > 0; i++) {
        await deps.sleep(250);
        left = deps.members(group);
      }
      if (left.length > 0) {
        // The leader is gone. Signalling the group now is only sound for members whose identity was seen while the
        // group's ownership was proven: a member that appeared after that may be a reused group id, and is not touched.
        const strangers = left.filter((member) => !observed.has(identityOf(member)));
        if (strangers.length > 0)
          throw new Error(
            `${unit.name} did not stop: ${strangers.length} process(es) of group ${group} were not seen while it was ` +
              `the unit's (${strangers.map((member) => member.pid).join(", ")}); not signalled, check them`,
          );
        if (!ownGroup)
          throw new Error(
            `${unit.name} did not stop: its group is not its own, and ${left.length} process(es) remain ` +
              `(${left.map((member) => member.pid).join(", ")}); not signalled`,
          );
        signal(unit, -group, "SIGKILL", "the members that survived the leader");
        for (let i = 0; i < 40 && deps.members(group).length > 0; i++) await deps.sleep(250);
        left = deps.members(group);
        if (left.length > 0)
          throw new Error(
            `${unit.name} did not stop: ${left.length} process(es) of its group ${group} are still there (${left.map((member) => member.pid).join(", ")})`,
          );
      }
      discard(unit);
    },
    async restart(unit) {
      await this.stop(unit);
      await this.start(unit);
    },
    async status(unit) {
      const entry = record(unit);
      return entry !== null && owned(entry) ? `running pid=${entry.pid}` : "stopped";
    },
    async remove(unit) {
      await this.stop(unit);
      rmSync(path(unit, "unit.json"), { force: true });
    },
    installed(unit) {
      return existsSync(path(unit, "unit.json"));
    },
    async running(unit) {
      const entry = record(unit);
      return entry !== null && owned(entry);
    },
  };
}

/** Host adapter: one detached supervisor and process group for each unit, scoped to this state directory. */
export function hostForeground(stateDir: string, options: { stopGraceMs?: number } = {}): ServiceManager {
  const dir = join(stateDir, "foreground");
  const supervisor = join(import.meta.dir, "supervisor.ts");
  const graceMs = options.stopGraceMs ?? 25_000;
  if (!Number.isInteger(graceMs) || graceMs < 1 || graceMs > 25_000) throw new Error("Invalid stop grace period");
  /** One `ps` answer for a pid: its state, its start time and its command line. Null when it is not there. */
  const probe = (pid: number) => {
    const check = spawnSync("ps", ["-p", String(pid), "-o", "stat=,lstart=,command="], { encoding: "utf8" });
    if (check.error) throw new Error("Cannot inspect foreground processes");
    const line = check.stdout.trim();
    return check.status === 0 && line !== "" ? line : null;
  };
  return foregroundManager({
    dir,
    spawn(unit) {
      const self = spawnSync("ps", ["-ww", "-p", String(process.pid), "-o", "command="], { encoding: "utf8" });
      if (self.error || self.status !== 0) throw new Error("Cannot inspect foreground processes");
      const logs = join(stateDir, "logs");
      mkdirSync(logs, { recursive: true, mode: 0o700 });
      const fd = openSync(join(logs, `${unit.name}.log`), "a", 0o600);
      try {
        const child = spawn(process.execPath, [supervisor, join(dir, `${unit.name}.unit.json`), String(graceMs)], {
          cwd: unit.workdir,
          env: unit.env,
          detached: true,
          stdio: ["ignore", fd, fd],
        });
        child.unref();
        if (!child.pid) throw new Error(`Failed to start ${unit.name}`);
        return { pid: child.pid, supervisor };
      } finally {
        closeSync(fd);
      }
    },
    owns(pid, expected) {
      const line = probe(pid);
      if (line === null) return false;
      const [state, ...rest] = line.split(/\s+/);
      if (state === undefined || state.startsWith("Z")) return false;
      const text = rest.join(" ");
      // The identity is the one recorded when the supervisor was started — its own script, wherever that checkout was —
      // and the unit definition in this state directory, which is the same file from any checkout. The start time is
      // what a recycled pid cannot repeat.
      const definition = expected.definition ?? join(dir, `${expected.unit}.unit.json`);
      if (!text.includes(definition)) return false;
      // The record names the supervisor it started, wherever that checkout was: a pinned install starts one from the
      // bootstrap checkout and is stopped by the installed release, and both are this unit's. A record without it proves
      // nothing.
      if (expected.supervisor === undefined) return false;
      if (!text.includes(expected.supervisor)) return false;
      if (expected.started !== undefined && !text.includes(expected.started)) return false;
      return true;
    },
    started(pid) {
      const check = spawnSync("ps", ["-p", String(pid), "-o", "lstart="], { encoding: "utf8" });
      if (check.error) throw new Error("Cannot inspect foreground processes");
      const line = check.stdout.trim();
      return check.status === 0 && line !== "" ? line : null;
    },
    members(pgid) {
      // The whole table, with each member's start time: the survivors of a group whose leader is gone are exactly what
      // this is for, and a reused group id has members the snapshot never saw.
      const check = spawnSync("ps", ["-A", "-ww", "-o", "pid=,pgid=,stat=,lstart="], { encoding: "utf8" });
      if (check.error) throw new Error("Cannot inspect foreground processes");
      if (check.status !== 0) throw new Error("Cannot inspect foreground processes");
      return check.stdout
        .split("\n")
        .map((line) => line.trim().split(/\s+/))
        .filter(
          ([pid, group, state]) => Number(group) === pgid && Number(pid) !== pgid && !!state && !state.startsWith("Z"),
        )
        .map(([pid, , , ...start]) => ({ pid: Number(pid), started: start.join(" ") }));
    },
    signal(pid, kind) {
      process.kill(pid, kind);
    },
    inspect(pid) {
      // `sid` is a Linux column; the macOS `ps` refuses it, and a query that fails there would report every live process
      // as gone. The group is read everywhere, the session only where the system has one.
      const columns = process.platform === "linux" ? "pgid=,sid=,command=" : "pgid=,command=";
      const check = spawnSync("ps", ["-p", String(pid), "-o", columns], { encoding: "utf8" });
      if (check.error) throw new Error("Cannot inspect foreground processes");
      const line = check.stdout.trim();
      if (check.status !== 0 || line === "") return null;
      const [pgid, ...rest] = line.split(/\s+/);
      const sid = process.platform === "linux" ? Number(rest.shift()) : null;
      return { pgid: Number(pgid), sid: sid !== null && Number.isInteger(sid) ? sid : null, command: rest.join(" ") };
    },
    log: (line) => console.log(line),
    sleep: (ms) => Bun.sleep(ms),
  });
}
