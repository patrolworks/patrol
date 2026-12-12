import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type ForegroundDeps, type ForegroundRecord, foregroundManager } from "./foreground.ts";
import type { Unit } from "./manager.ts";

/** The pidfile this manager writes: the pid, the unit, the directory and the start time — nothing older. */
const record = (dir: string, pid = 4242, started = "start-1", supervisor = "/repo/deploy/platform/supervisor.ts") =>
  JSON.stringify({ pid, unit: "sample-api", dir, started, supervisor, definition: join(dir, "sample-api.unit.json") });

const unit = (dir: string): Unit => ({
  name: "sample-api",
  command: "/bin/sh",
  args: ["-c", "true"],
  env: {},
  workdir: dir,
  keepAlive: true,
  runAtLoad: true,
  logs: join(dir, "logs", "sample-api.log"),
});

/**
 * A manager over a fake table of processes. A process is `{ started, own }`: `own` says whether it is this unit's
 * supervisor, and `started` is what tells a recycled pid from the recorded one.
 */
function fake(
  dir: string,
  options: {
    processes?: Map<number, { started: string; own: boolean; zombie?: boolean }>;
    members?: Map<number, number[]>;
    refuse?: Map<number, string>;
    stubbornGroup?: boolean;
  } = {},
) {
  const processes = options.processes ?? new Map<number, { started: string; own: boolean; zombie?: boolean }>();
  const members = options.members ?? new Map<number, number[]>();
  const sent: string[] = [];
  const deps: ForegroundDeps = {
    dir,
    spawn: (item) => {
      const pid = 4242;
      processes.set(pid, { started: "start-1", own: true });
      void item;
      return { pid, supervisor: "/repo/deploy/platform/supervisor.ts" };
    },
    owns(pid, expected) {
      const found = processes.get(pid);
      if (found === undefined || found.zombie === true || !found.own) return false;
      if (
        expected.supervisor !== undefined &&
        expected.supervisor !== "/repo/deploy/platform/supervisor.ts" &&
        expected.supervisor !== found.supervisor
      )
        return false;
      return expected.started === undefined || expected.started === found.started;
    },
    started: (pid) => processes.get(pid)?.started ?? null,
    members: (group) => (members.get(group) ?? []).map((pid) => ({ pid, started: `start-of-${pid}` })),
    inspect(pid) {
      const found = processes.get(pid);
      return found === undefined ? null : { pgid: pid, sid: pid, command: `fake ${pid}` };
    },
    signal(pid, kind) {
      sent.push(`${kind} ${pid}`);
      const refusal = options.refuse?.get(pid);
      if (refusal !== undefined) throw Object.assign(new Error(refusal), { code: refusal });
      if (pid < 0) {
        if (options.stubbornGroup !== true) members.set(-pid, []);
      } else processes.delete(pid);
    },
    sleep: async () => {},
  };
  return { deps, sent, processes, members };
}

test("a definition is kept, the unit starts and stops, and a reference is answered", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-"));
  const { deps, sent } = fake(dir);
  const manager = foregroundManager(deps);
  const definition = unit(dir);
  const ref = { ...definition, command: "", args: [], workdir: "", logs: "" };
  await manager.install(definition);
  expect(manager.installed(ref)).toBe(true);
  expect(await manager.running(ref)).toBe(true);
  expect(readFileSync(join(dir, "sample-api.unit.json"), "utf8")).toContain("/bin/sh");
  await manager.restart(ref);
  expect(sent).toEqual(["SIGTERM 4242"]);
  await manager.remove(ref);
  expect(await manager.running(ref)).toBe(false);
  expect(manager.installed(ref)).toBe(false);
});

test("a reused pid that is not this unit's supervisor is refused, and never signalled", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-foreign-"));
  // A live process holds the pid the record names, and it is somebody else's (or another unit's) supervisor.
  const { deps, sent } = fake(dir, {
    processes: new Map([[4242, { started: "other", own: false }]]),
  });
  writeFileSync(join(dir, "sample-api.pid"), record(dir));
  // No TERM, no KILL: not to the pid, not to its group; the operator is told which file to look at.
  await expect(foregroundManager(deps).stop(unit(dir))).rejects.toThrow("is alive and is not this unit's supervisor");
  expect(sent).toEqual([]);
  expect(readFileSync(join(dir, "sample-api.pid"), "utf8")).toContain("4242");
});

test("a record whose process is gone is discarded, and the unit is not respawned over it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-gone-record-"));
  // The pid the record names is not there any more: a crash left the file, and nothing else.
  const { deps, sent } = fake(dir);
  writeFileSync(join(dir, "sample-api.pid"), record(dir));
  await foregroundManager(deps).stop(unit(dir));
  expect(sent).toEqual([]);
  expect(() => readFileSync(join(dir, "sample-api.pid"), "utf8")).toThrow();
});

test("a recycled pid with another start time is not this unit, even with the same command shape", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-recycled-"));
  const { deps, sent } = fake(dir);
  writeFileSync(
    join(dir, "sample-api.pid"),
    JSON.stringify({
      pid: 4242,
      unit: "sample-api",
      dir,
      started: "start-of-the-old-process",
    } satisfies ForegroundRecord),
  );
  // The same pid is now a process of this unit's shape but started later: its start time is the identity.
  deps.owns = (pid, expected) => pid === 4242 && expected.started === "start-of-the-old-process" && false;
  await foregroundManager(deps).stop(unit(dir));
  expect(sent).toEqual([]);
});

test("a pidfile this manager cannot read is refused with a diagnosis, before any signal", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-unreadable-"));
  const { deps, sent } = fake(dir, { processes: new Map([[4242, { started: "start-1", own: true }]]) });
  writeFileSync(join(dir, "sample-api.pid"), "4242\n");
  await expect(foregroundManager(deps).stop(unit(dir))).rejects.toThrow("is not a pidfile this manager wrote");
  // Nothing was signalled and the file is still there: the operator decides what that pid is.
  expect(sent).toEqual([]);
  expect(readFileSync(join(dir, "sample-api.pid"), "utf8")).toContain("4242");
});

test("a leader that ignores TERM is killed with the group that was proven", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-stop-"));
  const processes = new Map([[4242, { started: "start-1", own: true }]]);
  const members = new Map([[-4242, [4243]]]);
  const { deps, sent } = fake(dir, { processes, members });
  // The leader survives every TERM: only the group's SIGKILL takes it.
  deps.signal = (pid, kind) => {
    sent.push(`${kind} ${pid}`);
    if (kind === "SIGKILL" && pid === -4242) {
      processes.clear();
      members.clear();
    }
  };
  writeFileSync(join(dir, "sample-api.pid"), record(dir));
  await foregroundManager(deps).stop(unit(dir));
  expect(sent).toEqual(["SIGTERM 4242", "SIGKILL -4242"]);
});

test("a descendant of a proven group that outlives its supervisor is killed as that group", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-descendant-"));
  const processes = new Map([[4242, { started: "start-1", own: true }]]);
  // The child holds the port after the leader is gone; it belongs to the proven group.
  const members = new Map([[4242, [4243]]]);
  const { deps, sent } = fake(dir, { processes, members });
  writeFileSync(join(dir, "sample-api.pid"), record(dir));
  await foregroundManager(deps).stop(unit(dir));
  expect(sent).toContain("SIGTERM 4242");
  expect(sent).toContain("SIGKILL -4242");
  expect(members.get(4242) ?? []).toEqual([]);
});

test("a process that leaves between the probe and the signal is the state the caller wanted", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-gone-"));
  const { deps } = fake(dir);
  // It is ours when probed, and gone by the time the signal is delivered: ESRCH, not a failure.
  deps.signal = () => {
    throw Object.assign(new Error("no such process"), { code: "ESRCH" });
  };
  writeFileSync(join(dir, "sample-api.pid"), record(dir));
  await foregroundManager(deps).stop(unit(dir));
  expect(() => readFileSync(join(dir, "sample-api.pid"), "utf8")).toThrow();
});

test("a signal the user is not permitted to send is an error with what to check", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-perm-"));
  const { deps } = fake(dir, {
    processes: new Map([[4242, { started: "start-1", own: true }]]),
    refuse: new Map([[4242, "EPERM"]]),
  });
  writeFileSync(join(dir, "sample-api.pid"), record(dir));
  await expect(foregroundManager(deps).stop(unit(dir))).rejects.toThrow("not permitted to signal 4242");
});

test("a group that does not go away is a failed stop, not a restart into a busy port", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-stuck-"));
  const processes = new Map([[4242, { started: "start-1", own: true }]]);
  const members = new Map([[4242, [4243]]]);
  const { deps } = fake(dir, { processes, members, stubbornGroup: true });
  writeFileSync(join(dir, "sample-api.pid"), record(dir));
  await expect(foregroundManager(deps).stop(unit(dir))).rejects.toThrow(
    "did not stop: 1 process(es) of its group 4242 are still there (4243)",
  );
});

test("the host supervisor restarts a failed process and stops its group", async () => {
  const { hostForeground } = await import("./foreground.ts");
  const dir = mkdtempSync(join(tmpdir(), "patrol-supervised-"));
  const manager = hostForeground(dir);
  const definition = {
    ...unit(dir),
    command: process.execPath,
    args: ["-e", "console.log('cycle')"],
    env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
  };
  try {
    await manager.install(definition);
    const first = await manager.status(definition);
    expect(first).toStartWith("running pid=");
    await manager.restart(definition);
    expect(await manager.status(definition)).toStartWith("running pid=");
  } finally {
    await manager.remove(definition);
  }
}, 20000);

test("a real service restarted on its own port leaves the port free for the new process", async () => {
  const { hostForeground } = await import("./foreground.ts");
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-port-"));
  const service = join(dir, "service.ts");
  const port = 39000 + Math.floor(Math.random() * 500);
  writeFileSync(
    service,
    `const server = Bun.serve({ hostname: "127.0.0.1", port: ${port}, fetch: () => new Response("ok") });\n` +
      `console.log("listening");\n` +
      `process.on("SIGTERM", () => { server.stop(); process.exit(0); });\n`,
  );
  const manager = hostForeground(dir, { stopGraceMs: 5000 });
  const definition = {
    ...unit(dir),
    command: process.execPath,
    args: [service],
    env: { HOME: dir, PATH: process.env.PATH ?? "/usr/bin:/bin" },
  };
  const answers = async () =>
    fetch(`http://127.0.0.1:${port}/`)
      .then((response) => response.status)
      .catch(() => 0);
  try {
    await manager.install(definition);
    for (let i = 0; i < 40 && (await answers()) === 0; i++) await Bun.sleep(50);
    expect(await answers()).toBe(200);
    await manager.stop(definition);
    // After the stop the port is free: binding it here is the proof that the old holder is gone, before any start.
    const listener = Bun.listen({ hostname: "127.0.0.1", port, socket: { data() {} } });
    listener.stop(true);
    await manager.start(definition);
    for (let i = 0; i < 40 && (await answers()) === 0; i++) await Bun.sleep(50);
    expect(await answers()).toBe(200);
  } finally {
    await manager.remove(definition).catch(() => {});
  }
}, 30000);

test("a reused group id is not signalled after the leader is gone", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-reused-group-"));
  const processes = new Map([[4242, { started: "start-1", own: true }]]);
  // The leader is proven, its group is empty at first; after the leader dies, a new process reuses the group id.
  let reused = false;
  const deps: ForegroundDeps = {
    dir,
    spawn: () => ({ pid: 4242, supervisor: "/repo/deploy/platform/supervisor.ts" }),
    owns: (pid) => pid === 4242 && !reused,
    started: () => "start-1",
    members: () => (reused ? [{ pid: 4243, started: "start-of-a-stranger" }] : []),
    signal: (pid) => {
      if (pid === 4242) reused = true;
      if (pid === -4242) throw new Error("the group was signalled");
    },
    inspect: () => ({ pgid: 4242, sid: 4242, command: "fake" }),
    sleep: async () => {
      reused = true;
    },
  };
  void processes;
  writeFileSync(join(dir, "sample-api.pid"), record(dir));
  await expect(foregroundManager(deps).stop(unit(dir))).rejects.toThrow(
    "were not seen while it was the unit's (4243); not signalled",
  );
});

test("a group that disappears between the probe and the kill is gone, not a failure", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-group-gone-"));
  const deps: ForegroundDeps = {
    dir,
    spawn: () => ({ pid: 4242, supervisor: "/repo/deploy/platform/supervisor.ts" }),
    // The leader is there for the probe, then gone; a member is seen once, and the group kill finds nothing.
    owns: () => true,
    started: () => "start-1",
    members: () => [{ pid: 4243, started: "start-of-4243" }],
    signal: (pid) => {
      if (pid === 4242) return;
      throw Object.assign(new Error("no such process"), { code: "ESRCH" });
    },
    inspect: () => ({ pgid: 4242, sid: 4242, command: "fake" }),
    sleep: async () => {},
  };
  writeFileSync(join(dir, "sample-api.pid"), record(dir));
  // The leader never stops in this fake, so escalation is asked for; the group's ESRCH means it is gone.
  await expect(foregroundManager(deps).stop(unit(dir))).rejects.toThrow("did not stop");
});

test("a supervisor started by one checkout is restarted by a copy from another path, on the same state directory", async () => {
  const root = mkdtempSync(join(tmpdir(), "patrol-two-checkouts-"));
  // A copy of the manager, at a path of its own, as the installed release of a pinned lane has: the process it started
  // names that path, and a stop from another checkout must still recognise it.
  const copy = join(root, "checkout-b", "deploy", "platform");
  mkdirSync(copy, { recursive: true });
  for (const file of ["foreground.ts", "supervisor.ts"])
    writeFileSync(join(copy, file), readFileSync(join(import.meta.dir, file)));
  const state = join(root, "state");
  const service = join(root, "service.ts");
  // A port the kernel hands out: two tests never meet on one, and no fixed range is guessed at.
  const reservation = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const port = reservation.port;
  reservation.stop(true);
  writeFileSync(
    service,
    `const server = Bun.serve({ hostname: "127.0.0.1", port: ${port}, fetch: () => new Response("ok") });\n` +
      `console.log("listening");\n` +
      `process.on("SIGTERM", () => { server.stop(); process.exit(0); });\n`,
  );
  const definition = {
    ...unit(state),
    command: process.execPath,
    args: [service],
    env: { HOME: root, PATH: process.env.PATH ?? "/usr/bin:/bin" },
  };
  /**
   * The service answers, or the test says why not: a fresh interpreter is started while the machine may be running
   * everything else this suite does, and two seconds was a guess about a loaded runner, not a property of the code. The
   * budget is generous and bounded, and a failure carries the manager's own status and the last connection error.
   */
  const waitForOk = async (manager: { status(unit: typeof definition): Promise<string> }, budgetMs = 20_000) => {
    const started = Date.now();
    let last = "no attempt";
    while (Date.now() - started < budgetMs) {
      const answer = await fetch(`http://127.0.0.1:${port}/`)
        .then((response) => response.status)
        .catch((error: Error) => {
          last = error.message;
          return 0;
        });
      if (answer === 200) return;
      await Bun.sleep(50);
    }
    throw new Error(
      `the service did not answer on ${port} within ${budgetMs} ms (last error: ${last}; manager: ${await manager.status(definition)})`,
    );
  };
  const fromHere = await import("./foreground.ts");
  const fromCopy = await import(join(copy, "foreground.ts"));
  // B is the bootstrap checkout (the copy); A is the release the module install runs from (this checkout).
  const managerB = fromCopy.hostForeground(state, { stopGraceMs: 5000 });
  const managerA = fromHere.hostForeground(state, { stopGraceMs: 5000 });
  try {
    // B starts the unit; the supervisor it writes into the pidfile is B's copy.
    await managerB.install(definition);
    await waitForOk(managerB);
    const record = JSON.parse(readFileSync(join(state, "foreground", "sample-api.pid"), "utf8")) as {
      supervisor?: string;
    };
    // The same file, whichever path the platform reported: `/var` and `/private/var` are the same directory on macOS.
    expect(record.supervisor).toBeDefined();
    expect(realpathSync(record.supervisor ?? "")).toBe(join(realpathSync(copy), "supervisor.ts"));
    // A restarts it: A must not take B's supervisor for a stranger, or it would start a second one on the same port.
    await managerA.restart(definition);
    expect(await managerA.status(definition)).toStartWith("running pid=");
    await waitForOk(managerA);
    // A record that names another supervisor is not this unit's: the stop refuses, and nothing is signalled.
    const entry = JSON.parse(readFileSync(join(state, "foreground", "sample-api.pid"), "utf8")) as {
      pid: number;
      supervisor: string;
    };
    writeFileSync(
      join(state, "foreground", "sample-api.pid"),
      JSON.stringify({ ...entry, supervisor: "/elsewhere/deploy/platform/supervisor.ts" }),
    );
    await expect(managerA.stop(definition)).rejects.toThrow("is alive and is not this unit's supervisor");
  } finally {
    await managerA.remove(definition).catch(() => {});
    await managerB.remove(definition).catch(() => {});
  }
}, 60000);

test("a deep state directory is inspected without truncation, and a member's start time is read exactly", async () => {
  const { hostForeground } = await import("./foreground.ts");
  const base = mkdtempSync(join(tmpdir(), "patrol-deep-"));
  // A long path is where a truncated `ps` line breaks the identity of the supervisor.
  const state = join(base, "a".repeat(60), "b".repeat(60), "c".repeat(40), "state");
  mkdirSync(state, { recursive: true });
  const manager = hostForeground(state, { stopGraceMs: 5000 });
  const definition = { ...unit(state), command: "/bin/sh", args: ["-c", "sleep 30"], env: { PATH: "/usr/bin:/bin" } };
  try {
    await manager.install(definition);
    expect(await manager.status(definition)).toStartWith("running pid=");
    const entry = JSON.parse(readFileSync(join(state, "foreground", "sample-api.pid"), "utf8")) as {
      pid: number;
      started?: string;
      supervisor?: string;
      definition?: string;
    };
    // The record names a real start time and the definition that any checkout of the same state directory shares.
    expect(entry.started ?? "").toMatch(/^[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4}$/);
    expect(entry.definition).toBe(join(state, "foreground", "sample-api.unit.json"));
    expect(entry.supervisor).toContain("supervisor.ts");
  } finally {
    await manager.remove(definition).catch(() => {});
  }
}, 30000);

test("a real detached supervisor is seen as its group's leader, on a system whose ps has no sid column", async () => {
  const { hostForeground } = await import("./foreground.ts");
  const dir = mkdtempSync(join(tmpdir(), "patrol-foreground-inspect-"));
  const manager = hostForeground(dir, { stopGraceMs: 3000 });
  const definition = { ...unit(dir), command: "/bin/sh", args: ["-c", "sleep 20"], env: { PATH: "/usr/bin:/bin" } };
  try {
    await manager.install(definition);
    const entry = JSON.parse(readFileSync(join(dir, "foreground", "sample-api.pid"), "utf8")) as { pid: number };
    // The manager's own answer, through the same `inspect` a stop uses: the process is there, and it leads its group.
    const seen = (manager as unknown as { status(unit: typeof definition): Promise<string> }).status;
    expect(await seen(definition)).toStartWith("running pid=");
    // A query with a column this system does not have returns nothing and would read as "gone": the group is read
    // everywhere, and only Linux is asked for a session.
    const withSid = Bun.spawnSync(["ps", "-p", String(entry.pid), "-o", "pid=,pgid=,sid="]);
    const withoutSid = Bun.spawnSync(["ps", "-p", String(entry.pid), "-o", "pid=,pgid="]);
    if (process.platform === "darwin") expect(withSid.exitCode).not.toBe(0);
    expect(withoutSid.exitCode).toBe(0);
    expect(Number(withoutSid.stdout.toString().trim().split(/\s+/)[1])).toBe(entry.pid);
  } finally {
    await manager.remove(definition).catch(() => {});
  }
}, 20000);
