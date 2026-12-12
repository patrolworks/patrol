/**
 * What the old command-line sweep could reach, and what the new teardown cannot.
 *
 * The evidence is the correlation of the v3 run: the old teardown signalled with `kill -TERM -N` at 03:16:56.889 and the
 * runner reported a shutdown 1–14 ms later, in the three jobs that had reached the teardown — the timing of a signal
 * that landed on the runner's own tree, not of an external cancellation. That the sweep's rule could select such a
 * process is what this test proves: a command line alone cannot tell an innocent process from a supervisor of a gone
 * home, and the old one signalled the whole group of every pid it matched. It does not claim to have seen the runner's
 * tree; the correlation is the cause, and the removal of the rule is the fix. The new teardown matches no command line:
 * a process is this job's when its identity is written down (a unit's pidfile), and the stop signals the unit's pid,
 * never a group of the caller.
 *
 * This test is deterministic and needs no runner: it builds the tree itself and uses real processes.
 */
import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Run, teardown } from "./live.ts";

const HOSTED = { CI: "true", GITHUB_ACTIONS: "true", RUNNER_TEMP: "/tmp", RUNNER_ENVIRONMENT: "github-hosted" };

/** The old sweep, as it was: the two substrings in the command line, and no identity at all. */
function oldSweep(psTable: string): number[] {
  const found: number[] = [];
  for (const line of psTable.split(/\r?\n/)) {
    if (!line.includes("deploy/platform/supervisor.ts") || !line.includes("patrol-install-e2e-")) continue;
    const pid = Number(/^\s*(\d+)/.exec(line)?.[1]);
    if (Number.isInteger(pid) && pid > 1) found.push(pid);
  }
  return found;
}

const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

test("the old command-line sweep reaches an innocent process, and the new teardown never signals it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-proof-teardown-"));
  // An innocent process whose argv carries what the old sweep looked for: a command line alone does not make it a
  // supervisor of this job.
  const innocent = Bun.spawn(["sh", "-c", "sleep 30; : deploy/platform/supervisor.ts patrol-install-e2e-somewhere"], {
    stdio: ["ignore", "ignore", "ignore"],
    env: { ...process.env, PATROL_PROOF: "1" },
  });
  try {
    await Bun.sleep(150);
    // What the old sweep saw: the argv alone is enough to name this process a supervisor.
    const ps = Bun.spawnSync(["ps", "-A", "-ww", "-o", "pid=,command="]).stdout.toString();
    expect(oldSweep(ps)).toContain(innocent.pid);
    // The new teardown, on an instance with no units and an empty engine: nothing of the tree is signalled, and the
    // innocent process is still there.
    const ran: string[] = [];
    const run: Run = async (argv) => {
      ran.push(argv.join(" "));
      const verb = argv.slice(1).join(" ");
      if (verb.startsWith("ps -a")) return { code: 0, out: "", err: "" };
      if (verb.startsWith("volume ls") || verb.startsWith("network ls")) return { code: 0, out: "", err: "" };
      return { code: 0, out: "", err: "" };
    };
    const state = join(dir, ".patrol");
    mkdirSync(state, { recursive: true });
    await teardown({
      run,
      state,
      units: "foreground",
      kind: "docker",
      cli: "docker",
      env: HOSTED,
      user: "runner",
      log: () => {},
    });
    expect(alive(innocent.pid)).toBe(true);
    // And no `kill` of any kind was sent: the new teardown has no sweep to send it from.
    expect(ran.some((line) => line.startsWith("kill "))).toBe(false);
  } finally {
    innocent.kill();
    rmSync(dir, { recursive: true, force: true });
  }
}, 20000);

test("a unit that is not a group leader is signalled by its pid, never by a group", async () => {
  // The manager's own decision, with fakes: the supervisor of this unit shares the caller's group, as a unit started
  // without a session of its own does. The stop must never send a negative pid.
  const dir = mkdtempSync(join(tmpdir(), "patrol-proof-noleader-"));
  try {
    const { foregroundManager } = await import("../../deploy/platform/foreground.ts");
    const signals: string[] = [];
    let aliveFlag = true;
    const manager = foregroundManager({
      dir,
      spawn: () => ({ pid: 7001, supervisor: "/repo/deploy/platform/supervisor.ts" }),
      owns: () => aliveFlag,
      started: () => "start",
      members: () => [],
      signal: (pid, kind) => {
        signals.push(`${kind} ${pid}`);
        if (pid > 0) aliveFlag = false;
      },
      // The unit's process is in a group that is not its own (a group id other than its pid).
      inspect: () => ({ pgid: 1, sid: 1, command: "shared" }),
      sleep: async () => {},
    });
    const definition = {
      name: "sample-api",
      command: "/bin/sh",
      args: ["-c", "true"],
      env: {},
      workdir: dir,
      keepAlive: true,
      runAtLoad: true,
      logs: join(dir, "sample-api.log"),
    };
    await manager.install(definition);
    await manager.stop(definition);
    // Only the pid: no `-pid`, and so no group of the caller.
    expect(signals).toEqual(["SIGTERM 7001"]);
    expect(signals.some((line) => line.includes(" -"))).toBe(false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
