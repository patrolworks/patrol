/** Detached child of the foreground manager; runs only the unit it was given. */
import { spawn, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import type { Unit } from "./manager.ts";

const file = process.argv[2];
if (!file) throw new Error("Missing unit definition");
const unit = JSON.parse(readFileSync(file, "utf8")) as Unit;
const graceMs = Number(process.argv[3] ?? 25_000);
if (!Number.isInteger(graceMs) || graceMs < 1 || graceMs > 25_000) throw new Error("Invalid stop grace period");
let stopping = false;
let wake: (() => void) | undefined;
let deadline: ReturnType<typeof setTimeout> | undefined;
/** Whether this supervisor leads its own group: it was spawned detached, and its pid is that group's id. */
const leadsGroup = (): boolean => {
  const check = spawnSync("ps", ["-p", String(process.pid), "-o", "pgid="], { encoding: "utf8" });
  if (check.error || check.status !== 0) return false;
  return Number(check.stdout.trim()) === process.pid;
};
/** The children this supervisor started, so a stop that cannot use the group still reaches them. Declared before the
 * signal handlers: a SIGTERM during the first wait must find the list, not a temporal dead zone. */
const children: { kill(signal: NodeJS.Signals): boolean }[] = [];
const stopGroup = (signal: "SIGTERM" | "SIGINT") => {
  if (stopping) return;
  stopping = true;
  wake?.();
  // Forward once, including to grandchildren — and only when this process leads the group. A negative pid is a group:
  // for a supervisor that is not its leader, `-process.pid` is somebody else's group, and the runner's is not this job's
  // to end. Without the leadership, the child is signalled on its own below.
  const leader = leadsGroup();
  if (leader) {
    try {
      process.kill(-process.pid, signal);
    } catch {}
    deadline = setTimeout(() => {
      try {
        process.kill(-process.pid, "SIGKILL");
      } catch {}
    }, graceMs);
  } else {
    for (const child of children) {
      try {
        child.kill(signal);
      } catch {}
    }
    deadline = setTimeout(() => {
      for (const child of children) {
        try {
          child.kill("SIGKILL");
        } catch {}
      }
    }, graceMs);
  }
};
process.on("SIGTERM", () => stopGroup("SIGTERM"));
process.on("SIGINT", () => stopGroup("SIGINT"));
/** A shell may exit before its children; wait for the entire group, excluding this leader and zombies. */
const groupHasChildren = () => {
  const result = spawnSync("ps", ["-A", "-o", "pid=,pgid=,stat="], { encoding: "utf8", detached: true });
  if (result.error || result.status !== 0) return true;
  return result.stdout.split("\n").some((line) => {
    const [pid, group, state] = line.trim().split(/\s+/);
    return Number(group) === process.pid && Number(pid) !== process.pid && !!state && !state.startsWith("Z");
  });
};
const wait = (ms: number) =>
  new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      wake = undefined;
      resolve();
    }, ms);
    wake = () => {
      clearTimeout(timer);
      wake = undefined;
      resolve();
    };
  });
if (!unit.runAtLoad && unit.interval !== undefined) await wait(unit.interval * 1000);
while (!stopping) {
  const child = spawn(unit.command, unit.args, { cwd: unit.workdir, env: unit.env, stdio: "inherit" });
  children.push(child);
  await new Promise<void>((resolve) => {
    child.once("exit", () => resolve());
    child.once("error", () => resolve());
  });
  children.splice(children.indexOf(child), 1);
  if (stopping || (!unit.keepAlive && unit.interval === undefined)) break;
  await wait(unit.interval !== undefined ? unit.interval * 1000 : 1000);
}
if (stopping) {
  while (groupHasChildren()) await Bun.sleep(100);
  if (deadline) clearTimeout(deadline);
}
