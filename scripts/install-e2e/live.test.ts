import { expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { installationNames } from "../../contract/runtime/index.ts";
import { runNamespace } from "./home.ts";
import {
  acquireEngineLock,
  addressProbes,
  commandReport,
  databaseReport,
  doctorOutcome,
  engineSelfTest,
  excusedPending,
  FAMILY_CONTAINER,
  failureDiagnostics,
  holdDefaultNetwork,
  isCleanCheck,
  LOCK_STALE_MS,
  must,
  NETWORK_ANCHOR,
  permitsRealInstall,
  portProbes,
  reaches,
  SELFTEST_DEFAULT,
  SELFTEST_NAMED,
  SELFTEST_NETWORK,
  speaksPostgres,
  successfulDoctorLines,
  teardown,
  waitFor,
} from "./live.ts";

/**
 * A CI home with an installation in it: a `patrol.yaml` that names its state directory, one unit log the foreground
 * manager wrote, and a secret of its own for the redaction to find.
 */
function installation() {
  const home = mkdtempSync(join(tmpdir(), "patrol-e2e-diag-"));
  const config = join(home, ".config/patrol");
  const state = join(home, ".patrol");
  mkdirSync(config, { recursive: true });
  mkdirSync(join(state, "logs"), { recursive: true });
  const secret = crypto.randomUUID();
  writeFileSync(
    join(config, "patrol.yaml"),
    `${JSON.stringify(
      {
        version: 1,
        instance: "install-e2e",
        state_dir: state,
        github: { owner: "patrol-ci" },
        deploy: { operators: ["ci"], required_checks: [] },
        repositories: { "patrol-ci/example": { operators: ["ci"], required_checks: [] } },
        modules: {},
      },
      null,
      2,
    )}\n`,
    { mode: 0o600 },
  );
  const url = `postgres://shell:${secret}@127.0.0.1:55688/patrol`;
  writeFileSync(join(config, "shell-secrets.env"), `PATROL_SHELL_DATABASE_URL=${url}\n`, { mode: 0o600 });
  const log = join(state, "logs", "omnipatrol-bridge.log");
  const lines = Array.from({ length: 200 }, (_, index) => `line ${index + 1}`);
  writeFileSync(log, `${lines.join("\n")}\nconnecting to ${url}\n`);
  return { home, log, secret };
}

/** An engine that answers what the diagnosis asks, and remembers every command it was given. */
function engine(names: string[], secret: string) {
  const ran: string[] = [];
  return {
    ran,
    run: async (argv: readonly string[]) => {
      const line = argv.join(" ");
      ran.push(line);
      if (line.endsWith("--format {{.Names}}") || line.endsWith("ls --all --quiet"))
        return { code: 0, out: `${names.join("\n")}\n`, err: "" };
      if (line.endsWith("ps -a") || line.endsWith("ls --all"))
        return { code: 0, out: `NAMES\n${names.join("\n")}\n`, err: "" };
      if (argv[argv.length - 2] === "--tail" || argv.includes("-n") || argv.includes("logs"))
        return { code: 0, out: `${argv.at(-1)} connects to ${secret}\n`, err: "" };
      return { code: 0, out: "", err: "" };
    },
  };
}

test("a real installation is only allowed on the family's runner, as its ci user", () => {
  // The user is named in every call: the answer must not depend on who runs this test.
  const runner = { CI: "true", GITHUB_ACTIONS: "true", RUNNER_TEMP: "/tmp/runner", RUNNER_ENVIRONMENT: "self-hosted" };
  expect(permitsRealInstall({}, "ci")).toBe(false);
  expect(permitsRealInstall({ CI: "true", GITHUB_ACTIONS: "true" }, "ci")).toBe(false);
  expect(permitsRealInstall(runner, "ci")).toBe(true);
  expect(permitsRealInstall({ PATROL_E2E_RUNNER: "ci" }, "ci")).toBe(true);
  // Anybody else, a runner included, gets none: another user's container daemon can be a production one.
  expect(permitsRealInstall(runner, "server")).toBe(false);
  expect(permitsRealInstall({ PATROL_E2E_RUNNER: "ci" }, "server")).toBe(false);
  expect(permitsRealInstall({ PATROL_E2E_RUNNER: "someone" }, "ci")).toBe(false);
});

test("setup must report no pending items and doctor prints only successful check names", () => {
  expect(isCleanCheck({ code: 0, out: "nothing is missing\n" })).toBe(true);
  expect(isCleanCheck({ code: 0, out: "pending: harness\n" })).toBe(false);
  expect(isCleanCheck({ code: 1, out: "nothing is missing\n" })).toBe(false);
  expect(
    successfulDoctorLines("ok tracepatrol.health\nFAIL private: opaque\nok shell.modules\nok private value\n"),
  ).toEqual(["ok tracepatrol.health", "ok shell.modules"]);
});

test("a failed command reports its recent output without exposing CI credentials", async () => {
  // The variable is named indirectly so the repository's secret scanner does not read a test value as a credential.
  const variable = ["PATROL_CI_GIT", "TOKEN"].join("_");
  const secret = crypto.randomUUID();
  const previous = process.env[variable];
  process.env[variable] = secret;
  try {
    const { must } = await import("./live.ts");
    const encoded = Buffer.from(`x-access-token:${secret}`).toString("base64");
    const script = `console.log('old line'); for (let i = 0; i < 90; i++) console.log('install detail'); console.error('failure detail', ${JSON.stringify(secret)}, ${JSON.stringify(encoded)}); process.exit(3)`;
    const failure = await must([process.execPath, "-e", script], "/tmp", "fake install", {
      diagnose: async () => "",
    }).catch((error: Error) => error);
    if (!(failure instanceof Error)) throw new Error("the failing command did not fail");
    expect(failure.message).toContain("fake install failed (exit 3)");
    expect(failure.message).toContain("install detail");
    expect(failure.message).toContain("failure detail");
    expect(failure.message).not.toContain(secret);
    expect(failure.message).not.toContain(encoded);
    expect(failure.message).not.toContain("old line");
  } finally {
    if (previous === undefined) delete process.env[variable];
    else process.env[variable] = previous;
  }
});

test("a failed step also reports the containers of the run and the logs of its units, redacted", async () => {
  const { home, log, secret } = installation();
  try {
    // No PostgreSQL container here: the databases it holds have a diagnosis of their own (the tests below).
    const podman = engine(["patrol-contextpatrol", "tracepatrol-query"], secret);
    const report = await failureDiagnostics(home, podman.run, undefined, { cli: "podman", kind: "docker" });
    // One listing, and the tail of every container of the installation — a dedicated runner has nothing else.
    expect(podman.ran).toEqual([
      "podman ps -a --format {{.Names}}",
      "podman ps -a",
      "podman logs --tail 80 patrol-contextpatrol",
      "podman logs --tail 80 tracepatrol-query",
      "lsof -nP -iTCP -sTCP:LISTEN",
      "arp -an",
      "netstat -rn -f inet",
      "podman network ls",
    ]);
    expect(report).toContain("$ podman ps -a");
    expect(report).toContain("$ podman logs --tail 80 patrol-contextpatrol");
    expect(report).toContain("patrol-contextpatrol connects to [redacted]");
    expect(report).not.toContain(secret);
    // The unit log of the foreground manager, named, tailed to the same 80 lines and redacted the same way.
    expect(report).toContain(log);
    expect(report).toContain("line 200");
    expect(report).toContain("connecting to [redacted]");
    expect(report).not.toContain("\nline 122\n");
    expect(report).toContain("line 123");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("the listing is the engine's own, because the port has no listing of its own", async () => {
  const { home } = installation();
  try {
    const apple = engine(["patrol-postgres"], "a-secret-of-the-run");
    await failureDiagnostics(home, apple.run, undefined, { kind: "apple" });
    expect(apple.ran.slice(0, 2)).toEqual(["container ls --all --quiet", "container ls --all"]);
    expect(apple.ran[2]).toBe("container logs -n 80 patrol-postgres");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a machine with no container engine says so instead of failing the diagnosis", async () => {
  const { home } = installation();
  try {
    const ran: string[] = [];
    const report = await failureDiagnostics(
      home,
      async (argv) => {
        ran.push(argv.join(" "));
        return { code: 127, out: "", err: `${argv[0]}: command not found` };
      },
      undefined,
      { kind: "docker" },
    );
    expect(ran).toEqual([
      "docker ps -a --format {{.Names}}",
      "docker ps -a",
      "lsof -nP -iTCP -sTCP:LISTEN",
      "arp -an",
      "netstat -rn -f inet",
      "docker network ls",
    ]);
    // The listing that failed is the report's first section; the listening ports are the only other one, and say as much.
    expect(report.split("\n$ ").length).toBe(5);
    expect(report).toContain("lsof: command not found");
    expect(report).toContain("docker: command not found");
    // The unit logs do not depend on the engine, so they are still there.
    expect(report).toContain("omnipatrol-bridge.log");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("the diagnosis travels with the failure, and never hides it", async () => {
  const { home } = installation();
  try {
    const carried = await must([process.execPath, "-e", "process.exit(3)"], home, "install tracepatrol", {
      diagnose: async () => "THE DIAGNOSIS",
    }).catch((error: Error) => error);
    if (!(carried instanceof Error)) throw new Error("the failing command did not fail");
    expect(carried.message).toContain("install tracepatrol failed (exit 3)");
    expect(carried.message).toContain("THE DIAGNOSIS");

    const broken = await must([process.execPath, "-e", "process.exit(4)"], home, "install contextpatrol", {
      diagnose: () => Promise.reject(new Error("the engine is gone")),
    }).catch((error: Error) => error);
    if (!(broken instanceof Error)) throw new Error("the failing command did not fail");
    expect(broken.message).toContain("install contextpatrol failed (exit 4)");
    expect(broken.message).not.toContain("the engine is gone");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("the doctor of a job without a sandbox host excuses one named check and nothing else", () => {
  const healthy = "ok omnipatrol.health\nok omnipatrol.verify\nok shell.login\nok shell.modules\n";
  expect(doctorOutcome(healthy)).toEqual({
    ok: ["omnipatrol.health", "omnipatrol.verify", "shell.login", "shell.modules"].map((name) => `ok ${name}`),
    allowed: [],
    failed: [],
  });

  // The sandbox host is not part of this installation: its image is arm64 only and its gateway is a machine service.
  const excused = doctorOutcome(`${healthy}FAIL omnipatrol.doctor: the gateway service is not installed`);
  expect(excused.allowed).toEqual(["FAIL omnipatrol.doctor: the gateway service is not installed"]);
  expect(excused.failed).toEqual([]);

  // Nothing else is excused: not the health, not the verify, not another module's doctor.
  for (const line of [
    "FAIL omnipatrol.health: http://127.0.0.1:3204/health did not answer",
    "FAIL omnipatrol.verify: the module said no",
    "FAIL contextpatrol.doctor: the mirror resolves no HEAD commit",
    "FAIL shell.login: the shell does not answer",
  ]) {
    const found = doctorOutcome(`${healthy}${line}`);
    expect([line, found.failed]).toEqual([line, [line]]);
    expect([line, found.allowed]).toEqual([line, []]);
  }

  // An allowance of another job's making is possible, and the default is the one this job needs.
  expect(doctorOutcome("FAIL tracepatrol.doctor: no smoke span", [/^FAIL tracepatrol\.doctor:/]).allowed).toEqual([
    "FAIL tracepatrol.doctor: no smoke span",
  ]);
});

/** The lines `deploy/setup.ts` prints at the end of a `--check`: `listed()` for each item, or the one sentence. */
const checkOutput = (...pending: string[]) =>
  `ok prerequisites\nok patrol.yaml\n${pending.length === 0 ? "nothing is missing" : pending.join("\n")}\n`;
const ARCH = "optional platform:arch: The sandbox image is arm64 and this runner is x86_64 (the module's setup)";

test("a check is clean when nothing is missing, or when all that is left is excused by name", () => {
  expect(isCleanCheck({ code: 0, out: checkOutput() })).toBe(true);
  // The optional item the runner cannot do anything about, alone, is a clean check.
  expect(isCleanCheck({ code: 0, out: checkOutput(ARCH) })).toBe(true);
  expect(excusedPending(checkOutput(ARCH))).toEqual([ARCH]);
});

test("a check is not clean when anything else is left, or when the code says no", () => {
  // Another optional item, next to the excused one or on its own, is not this job's to excuse.
  const ocr = "optional tool:ocr: Install open-code-review 1.14.7 (patrol setup)";
  expect(isCleanCheck({ code: 0, out: checkOutput(ARCH, ocr) })).toBe(false);
  expect(isCleanCheck({ code: 0, out: checkOutput(ocr) })).toBe(false);
  expect(excusedPending(checkOutput(ARCH, ocr))).toEqual([ARCH]);
  // A blocking item is never excused, not even next to the arch one.
  const app = "BLOCKING github-app: The GitHub App goes in ~/.config/patrol/secrets.env (patrol setup)";
  expect(isCleanCheck({ code: 0, out: checkOutput(ARCH, app) })).toBe(false);
  expect(isCleanCheck({ code: 1, out: checkOutput(ARCH) })).toBe(false);
  expect(isCleanCheck({ code: 1, out: checkOutput() })).toBe(false);
  // An output that is not a check's answer is not a clean check either.
  expect(isCleanCheck({ code: 0, out: "pending: harness\n" })).toBe(false);
  expect(isCleanCheck({ code: 0, out: "" })).toBe(false);
});

test("the diagnosis of a check that never passed carries what it said, redacted", async () => {
  const { home, secret } = installation();
  try {
    const report = commandReport(
      "deploy.sh setup --check",
      {
        code: 1,
        out: `FAIL github-app: ${secret}\nBLOCKING github-app: The GitHub App goes in secrets.env (patrol setup)\n`,
        err: `boom ${secret}`,
      },
      home,
    );
    expect(report).toContain("$ deploy.sh setup --check (exit 1)");
    expect(report).toContain("stdout:");
    expect(report).toContain("BLOCKING github-app: The GitHub App goes in secrets.env (patrol setup)");
    expect(report).toContain("stderr:");
    expect(report).toContain("boom [redacted]");
    expect(report).not.toContain(secret);
    expect(commandReport("deploy.sh setup --check", null, home)).toBe("$ deploy.sh setup --check\nnever answered");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a command that does not answer is killed at its budget, and the error carries what it printed", async () => {
  const { home, secret } = installation();
  try {
    const started = Date.now();
    // The secret rides on stdin, as the only secret this job ever hands a command does; what the command prints of it
    // is what the error has to redact.
    const script =
      "const text = await Bun.stdin.text(); console.log('partial ' + text.trim()); setTimeout(() => {}, 60000)";
    const failure = await must([process.execPath, "-e", script], home, "a slow step", {
      input: `${secret}\n`,
      timeoutMs: 700,
      diagnose: async () => "",
    }).catch((error: Error) => error);
    if (!(failure instanceof Error)) throw new Error("the slow command did not fail");
    // Killed at its own budget, not at the job's: an hour of silence is what this replaces.
    expect(Date.now() - started).toBeLessThan(20_000);
    expect(failure.message).toContain("a slow step:");
    expect(failure.message).toContain("did not answer within 700ms and was killed");
    expect(failure.message).toContain("partial [redacted]");
    expect(failure.message).not.toContain(secret);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a wait gives up on a wall clock, and a slow first answer is not a failure", async () => {
  let attempts = 0;
  const started = Date.now();
  const gave = await waitFor(async () => ++attempts === 0, "a check that never passes", undefined, {
    budgetMs: 400,
    pauseMs: 50,
  }).catch((error: Error) => error);
  if (!(gave instanceof Error)) throw new Error("the wait did not give up");
  const spent = Date.now() - started;
  expect(spent).toBeGreaterThanOrEqual(400);
  expect(spent).toBeLessThan(10_000);
  expect(gave.message).toContain("a check that never passes did not pass within 0s of waiting");
  expect(gave.message).toContain(`${attempts} attempt(s)`);

  // The budget is for retrying: one attempt that is slower than the budget and succeeds is a success.
  let slow = 0;
  await expect(
    waitFor(
      async () => {
        slow += 1;
        await Bun.sleep(300);
        return true;
      },
      "a slow answer",
      undefined,
      { budgetMs: 50, pauseMs: 10 },
    ),
  ).resolves.toBeUndefined();
  expect(slow).toBe(1);

  // And what the diagnosis says travels with the giving up.
  const diagnosed = await waitFor(
    async () => false,
    "doctor",
    async () => "THE DIAGNOSIS",
    {
      budgetMs: 20,
      pauseMs: 5,
    },
  ).catch((error: Error) => error);
  if (!(diagnosed instanceof Error)) throw new Error("the wait did not give up");
  expect(diagnosed.message).toContain("THE DIAGNOSIS");
});

/** What the CI user's own environment looks like to the gate: a self-hosted runner, or a hand run of that user. */
const ciEnv = {
  CI: "true",
  GITHUB_ACTIONS: "true",
  RUNNER_TEMP: "/tmp/runner",
  RUNNER_ENVIRONMENT: "self-hosted",
};

/** An engine that answers a teardown: what it lists, what it has, and the process table it shows. */
function residue(
  options: {
    containers?: string[];
    volumes?: string[];
    networks?: string[];
    /** A removal the engine refuses for a real reason: in use, not absent. */
    keepNetwork?: boolean;
    ps?: string;
  } = {},
) {
  const containers = options.containers ?? [];
  const volumes = options.volumes ?? [];
  const networks = options.networks ?? [];
  const ran: string[] = [];
  const run = async (argv: readonly string[]) => {
    const line = argv.join(" ");
    ran.push(line);
    if (line.startsWith("ps -ww")) return { code: 0, out: options.ps ?? "", err: "" };
    if (/--format {{\.Names?}}$|--quiet$/.test(line)) {
      const out = line.includes("volume") ? volumes : line.includes("network") ? networks : containers;
      return { code: 0, out: `${out.join("\n")}\n`, err: "" };
    }
    const name = argv.at(-1) ?? "";
    // A stop leaves the name in the engine's listing; only a removal takes it out.
    if (argv[1] === "stop") return { code: 0, out: "", err: "" };
    if (line.includes("network")) {
      if (options.keepNetwork) return { code: 1, out: "", err: "the network is in use" };
      const at = networks.indexOf(name);
      if (at >= 0) networks.splice(at, 1);
      return { code: 0, out: "", err: "" };
    }
    const known = line.includes("volume") ? volumes : containers;
    if (!known.includes(name)) return { code: 1, out: "", err: `No such: ${name}` };
    // A removal that the engine accepts takes the name out of its listings.
    const at = known.indexOf(name);
    known.splice(at, 1);
    return { code: 0, out: "", err: "" };
  };
  return { ran, run };
}

test("the teardown takes back what the engine lists, and asks for nothing it did not list", async () => {
  const engine = residue({
    containers: ["patrol-postgres", "tracepatrol-query", "somebody-else"],
    volumes: ["patrol_postgres", "somebody_elses"],
    networks: ["patrol", "somebody-elses"],
    ps: "  4242 bun /checkout/deploy/platform/supervisor.ts /tmp/runner/patrol-install-e2e-abc/.patrol/foreground/shell.unit.json\n  9999 grep supervisor.ts\n",
  });
  const lines: string[] = [];
  const removed = await teardown({
    run: engine.run,
    kind: "docker",
    env: ciEnv,
    user: "ci",
    log: (line) => lines.push(line),
  });
  expect(removed).toEqual([
    "container patrol-postgres",
    "container tracepatrol-query",
    "volume patrol_postgres",
    "network patrol",
  ]);
  // What is not the family's is never touched, and a grep of the process table is not a supervisor.
  expect(engine.ran.some((line) => line.includes("somebody"))).toBe(false);
  expect(engine.ran.some((line) => line.endsWith("-9999"))).toBe(false);
  // A name the engine did not list is never asked for: this engine answers the same sentence for a name it never had
  // and for one it cannot take back, and only the second of those is worth a line in the log.
  for (const absent of ["patrol-db-test", "patrol-contextpatrol", "tracepatrol_clickhouse", "tracepatrol-nats"])
    expect([absent, engine.ran.some((line) => line.includes(absent))]).toEqual([absent, false]);
  expect(engine.ran).toContain("docker network rm patrol");
  // The supervisors of an instance are its units, stopped through the manager; this teardown had no instance and swept
  // nothing, so no process of this table was signalled.
  expect(engine.ran.some((line) => line.startsWith("kill "))).toBe(false);
  expect(lines.join("\n")).toContain("teardown: removed container patrol-postgres");
});

test("a removal the engine refuses is a real error, and is said", async () => {
  const engine = residue({ networks: ["patrol"], keepNetwork: true });
  const lines: string[] = [];
  await expect(
    teardown({
      run: engine.run,
      kind: "docker",
      env: ciEnv,
      user: "ci",
      log: (line) => lines.push(line),
    }),
  ).rejects.toThrow("network patrol stayed: the network is in use");
  expect(lines.join("\n")).toContain("teardown: network patrol stayed: the network is in use");
});

test("the teardown speaks the verbs of the engine this platform gets", async () => {
  const engine = residue({
    containers: ["patrol-postgres"],
    volumes: ["patrol_postgres"],
    networks: ["patrol"],
  });
  await teardown({ run: engine.run, kind: "apple", env: ciEnv, user: "ci", log: () => {} });
  expect(engine.ran).toContain("container ls --all --quiet");
  expect(engine.ran).toContain("container volume ls --quiet");
  expect(engine.ran).toContain("container network ls --quiet");
  expect(engine.ran).toContain("container delete --force patrol-postgres");
  expect(engine.ran).toContain("container volume delete patrol_postgres");
  expect(engine.ran).toContain("container network delete patrol");
});

test("the teardown is refused for every user but the CI one, and emits nothing at all", async () => {
  for (const user of ["server", "runner", "root"]) {
    const engine = residue({ containers: ["patrol-postgres"], volumes: ["patrol_postgres"], networks: ["patrol"] });
    const refused = await teardown({
      run: engine.run,
      kind: "docker",
      env: { ...ciEnv, PATROL_E2E_RUNNER: "ci" },
      user,
      log: () => {},
    }).catch((error: Error) => error);
    if (!(refused instanceof Error)) throw new Error(`the teardown ran as ${user}`);
    expect([user, refused.message]).toEqual([user, expect.stringContaining(`restricted to the ci user`)]);
    expect([user, refused.message]).toEqual([user, expect.stringContaining(`this process is ${user}`)]);
    // Not one command reached the engine: on this user the names belong to the installation in use.
    expect([user, engine.ran]).toEqual([user, []]);
  }
});

test("a residue already gone is not a failure, but an engine that does not answer is", async () => {
  const engine = residue({});
  const lines: string[] = [];
  const removed = await teardown({
    run: engine.run,
    kind: "docker",
    env: ciEnv,
    user: "ci",
    log: (l) => lines.push(l),
  });
  expect(removed).toEqual([]);
  expect(lines.join("\n")).not.toContain("could not");
  // An engine that does not answer at all is not a clean engine: the teardown fails, so the caller cannot read silence
  // as a cleanup. This is what left a volume and a network behind in the hosted validation.
  await expect(
    teardown({
      run: async () => ({ code: 1, out: "", err: "cannot connect to the engine" }),
      kind: "docker",
      env: ciEnv,
      user: "ci",
      log: (l) => lines.push(l),
    }),
  ).rejects.toThrow("could not prove the engine is clean");
  expect(lines.join("\n")).toContain("cannot connect to the engine");
});

test("a published port is tried from the host: a listener answers, a closed port says why, and no secret is printed", async () => {
  const open = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const closed = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const refused = closed.port;
  closed.stop(true);
  const home = mkdtempSync(join(tmpdir(), "patrol-e2e-ports-"));
  try {
    expect(await reaches(open.port)).toBe("accepts connections");
    expect(await reaches(refused, 500)).not.toBe("accepts connections");
    mkdirSync(join(home, ".config/patrol"), { recursive: true });
    writeFileSync(
      join(home, ".config/patrol/patrol.yaml"),
      JSON.stringify({ postgres: { port: open.port }, shell: { port: refused }, secret: "hunter2" }),
    );
    const report = await portProbes(home);
    expect(report).toContain(`postgres 127.0.0.1:${open.port}: accepts connections`);
    expect(report).toContain(`shell 127.0.0.1:${refused}: `);
    expect(report).not.toContain("hunter2");
    expect(await portProbes(join(home, "missing"))).toContain("the file could not be read");
  } finally {
    open.stop(true);
    rmSync(home, { recursive: true, force: true });
  }
});

test("a port is told apart by what answers behind it: a server, a forwarder that closes, and nothing", async () => {
  const server = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      data(socket) {
        socket.write(new Uint8Array([78]));
        socket.end();
      },
    },
  });
  const forwarder = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open(socket) {
        socket.end();
      },
      data() {},
    },
  });
  const gone = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const nobody = gone.port;
  gone.stop(true);
  try {
    expect(await speaksPostgres(server.port)).toBe("answers the PostgreSQL handshake (N)");
    expect(await speaksPostgres(forwarder.port)).toContain("nothing speaks PostgreSQL");
    expect(await speaksPostgres(nobody, 500)).toContain("connection failed");
  } finally {
    server.stop(true);
    forwarder.stop(true);
  }
});

test("the containers of a listing are tried at their own address, past the forwarder, and nothing else is", async () => {
  const server = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      data(socket) {
        socket.write(new Uint8Array([78]));
        socket.end();
      },
    },
  });
  try {
    const listing = [
      "ID               IMAGE                          OS     ARCH   STATE    IP               CPUS  MEMORY   STARTED",
      "patrol-postgres  docker.io/library/postgres:17  linux  arm64  running  127.0.0.1/24     4     1024 MB  2026-12-09T14:58:54Z",
      "tracepatrol-nats docker.io/library/nats:2       linux  arm64  running  10.1.2.3/24  4     1024 MB  2026-12-09T14:58:54Z",
    ].join("\n");
    const report = await addressProbes(listing);
    expect(report).toContain("patrol-postgres 127.0.0.1:5432: ");
    expect(report).not.toContain("tracepatrol-nats");
    expect(await addressProbes("nothing here")).toContain("none with an address");
  } finally {
    server.stop(true);
  }
});

test("the default network is held first on the Apple engine, for the CI user only, and nowhere else", async () => {
  const ran: string[] = [];
  const run = async (argv: readonly string[]) => {
    ran.push(argv.join(" "));
    return { code: 0, out: "", err: "" };
  };
  const lines: string[] = [];
  expect(await holdDefaultNetwork({ run, kind: "apple", env: ciEnv, user: "ci", log: (l) => lines.push(l) })).toBe(
    true,
  );
  expect(ran).toEqual([`container run --detach --name ${NETWORK_ANCHOR} docker.io/library/postgres:17 sleep infinity`]);
  // The anchor is of the family the teardown takes back, so the end of the job removes it.
  expect(FAMILY_CONTAINER.test(NETWORK_ANCHOR)).toBe(true);
  ran.length = 0;
  expect(await holdDefaultNetwork({ run, kind: "docker", env: ciEnv, user: "ci" })).toBe(false);
  expect(ran).toEqual([]);
  await expect(holdDefaultNetwork({ run, kind: "apple", env: ciEnv, user: "server" })).rejects.toThrow(
    "only for the ci user",
  );
  expect(ran).toEqual([]);
  const failing = async () => ({ code: 1, out: "", err: "no such image" });
  expect(
    await holdDefaultNetwork({ run: failing, kind: "apple", env: ciEnv, user: "ci", log: (l) => lines.push(l) }),
  ).toBe(false);
  expect(lines.join("\n")).toContain("could not be held: no such image");
});

/** An engine that answers a self-test: the network, both containers, and what each `pg_isready` says. */
function selfTestEngine(options: { ready?: (name: string) => boolean } = {}) {
  const ran: string[] = [];
  const run = async (argv: readonly string[]) => {
    const line = argv.join(" ");
    ran.push(line);
    if (line.includes("pg_isready")) {
      const name = argv[argv.indexOf("exec") + 1] ?? "";
      const ready = options.ready ? options.ready(name) : true;
      return ready ? { code: 0, out: "", err: "" } : { code: 1, out: "", err: "no response" };
    }
    if (line.endsWith("ls --all")) return { code: 0, out: "NAMES\npatrol-selftest-named 10.0.0.2/24\n", err: "" };
    return { code: 0, out: "", err: "" };
  };
  return { ran, run };
}

/** Two ports nobody has to give up: the self-test asks for its own, and a test says which they are. */
const ports = (from: number) => {
  let next = from;
  return () => next++;
};

test("the engine self-test proves both networks from the host, and takes its own containers back", async () => {
  const engine = selfTestEngine();
  const lines: string[] = [];
  const probed: number[] = [];
  await engineSelfTest({
    run: engine.run,
    kind: "apple",
    env: ciEnv,
    user: "ci",
    port: ports(55101),
    probe: async (port) => {
      probed.push(port);
      return "answers the PostgreSQL handshake (N)";
    },
    pauseMs: 1,
    log: (line) => lines.push(line),
  });
  // One container on a named network and one on the default: the route that breaks is the named one's.
  expect(engine.ran).toContain("container network create patrol-selftest");
  const named = engine.ran.find((line) => line.includes(`--name ${SELFTEST_NAMED}`)) ?? "";
  const plain = engine.ran.find((line) => line.includes(`--name ${SELFTEST_DEFAULT}`)) ?? "";
  expect(named).toContain("--network patrol-selftest");
  expect(named).toContain("--publish 127.0.0.1:55101:5432");
  expect(plain).not.toContain("--network");
  expect(plain).toContain("--publish 127.0.0.1:55102:5432");
  // A secret is never an argument: the trust setting rides in a file the engine reads.
  expect(named).toContain("--env-file");
  expect(named).not.toContain("POSTGRES_HOST_AUTH_METHOD");
  // Both are asked from the host, and readiness inside each is two answers in a row.
  expect(probed).toEqual([55101, 55102]);
  expect(engine.ran.filter((line) => line.includes("pg_isready")).length).toBe(4);
  expect(lines.join("\n")).toContain("self-test: patrol-selftest-named on the patrol-selftest network");
  expect(lines.join("\n")).toContain("self-test: patrol-selftest-default on the default network");
  // Whatever it proved, it takes its own things back.
  for (const name of [SELFTEST_NAMED, SELFTEST_DEFAULT]) {
    expect(engine.ran).toContain(`container delete --force ${name}`);
  }
  expect(engine.ran).toContain("container network delete patrol-selftest");
});

test("the engine self-test names the network the host lost its route to", async () => {
  // Both are healthy inside their own container, as the real failure is: it is the host that cannot reach one of them.
  const engine = selfTestEngine();
  const lines: string[] = [];
  const failure = await engineSelfTest({
    run: engine.run,
    kind: "apple",
    env: ciEnv,
    user: "ci",
    port: ports(55201),
    // The bad order, which is the one the anchor exists for: the default network answers, the named one does not.
    probe: async (port) =>
      port === 55201 ? "no answer to the PostgreSQL handshake (timed out)" : "answers the PostgreSQL handshake (N)",
    attempts: 3,
    pauseMs: 1,
    log: (line) => lines.push(line),
  }).catch((error: Error) => error);
  if (!(failure instanceof Error)) throw new Error("a route the host lost did not fail the self-test");
  expect(failure.message).toContain("the host lost its route to the network patrol-selftest");
  expect(failure.message).toContain(SELFTEST_NAMED);
  // The two probes that say which side is at fault are printed before the failure.
  expect(lines.join("\n")).toContain("ports of patrol.yaml, from the host:");
  expect(lines.join("\n")).toContain("containers, straight to their addresses:");
  // And the proof still takes its own containers back.
  expect(engine.ran).toContain(`container delete --force ${SELFTEST_NAMED}`);
  expect(engine.ran).toContain("container network delete patrol-selftest");
});

test("the engine self-test is refused for another user, and asks nothing of an engine with no host bridge", async () => {
  const refused = selfTestEngine();
  await expect(
    engineSelfTest({ run: refused.run, kind: "apple", env: ciEnv, user: "server", log: () => {} }),
  ).rejects.toThrow("the engine self-test runs only for the ci user");
  expect(refused.ran).toEqual([]);

  const other = selfTestEngine();
  await engineSelfTest({ run: other.run, kind: "docker", env: ciEnv, user: "ci", log: () => {} });
  expect(other.ran).toEqual([]);
});

test("the engine lock is one run at a time, and a holder that is gone or old is taken over", async () => {
  const dir = join(mkdtempSync(join(tmpdir(), "patrol-e2e-lock-")), "engine.lock");
  const said: string[] = [];
  const ci = { env: ciEnv, user: "ci", log: (line: string) => said.push(line) };
  try {
    const first = await acquireEngineLock({ dir, owner: { run: "1", pid: process.pid }, ...ci });
    expect(readFileSync(join(dir, "owner.json"), "utf8")).toContain('"run":"1"');

    // A second run waits for a holder that is alive and recent, and gives up saying who holds it.
    const blocked = await acquireEngineLock({
      dir,
      owner: { run: "2", pid: process.pid },
      ...ci,
      waitMs: 30,
      pauseMs: 10,
    }).catch((error: Error) => error);
    if (!(blocked instanceof Error)) throw new Error("a second run took the engine");
    expect(blocked.message).toContain("the engine is in use: run 1");

    // A holder whose process is gone is taken over, and the run that lost it removes nothing on its way out.
    const stolen = await acquireEngineLock({ dir, owner: { run: "3", pid: process.pid }, ...ci, alive: () => false });
    expect(stolen.owner.run).toBe("3");
    expect(said.join("\n")).toContain("engine lock: taking over from run 1 (pid");
    first.release();
    expect(existsSync(join(dir, "owner.json"))).toBe(true);
    expect(readFileSync(join(dir, "owner.json"), "utf8")).toContain('"run":"3"');
    stolen.release();
    expect(existsSync(dir)).toBe(false);
    stolen.release();

    // A holder that is alive but older than an install is a run that died without releasing, and is taken over too.
    const aged = await acquireEngineLock({ dir, owner: { run: "4", pid: process.pid }, ...ci, now: () => 1000 });
    const taken = await acquireEngineLock({
      dir,
      owner: { run: "5", pid: process.pid },
      ...ci,
      now: () => 1000 + LOCK_STALE_MS,
      alive: () => true,
    });
    expect(taken.owner.run).toBe("5");
    aged.release();
    taken.release();
    expect(existsSync(dir)).toBe(false);
  } finally {
    rmSync(dirname(dir), { recursive: true, force: true });
  }
});

test("the engine lock is refused for any user but the CI one, and takes nothing", async () => {
  const dir = join(mkdtempSync(join(tmpdir(), "patrol-e2e-lock-")), "engine.lock");
  try {
    await expect(
      acquireEngineLock({ dir, owner: { run: "1", pid: process.pid }, env: ciEnv, user: "server", log: () => {} }),
    ).rejects.toThrow("the engine lock is taken only for the ci user");
    expect(existsSync(dir)).toBe(false);
  } finally {
    rmSync(dirname(dir), { recursive: true, force: true });
  }
});

test("a lock with no record is somebody else's until it is plainly abandoned", async () => {
  const root = mkdtempSync(join(tmpdir(), "patrol-e2e-lock-"));
  const dir = join(root, "engine.lock");
  try {
    // The window between the directory and its record: taking the lock here lets two jobs into one engine.
    mkdirSync(dir);
    const said: string[] = [];
    const log = (line: string) => said.push(line);
    const blocked = await acquireEngineLock({
      dir,
      owner: { run: "2", pid: process.pid },
      env: ciEnv,
      user: "ci",
      waitMs: 40,
      pauseMs: 10,
      log,
    }).catch((error: Error) => error);
    if (!(blocked instanceof Error)) throw new Error("a lock that was just created was taken over");
    expect(blocked.message).toContain("a holder that has not written its record yet");
    expect(existsSync(dir)).toBe(true);
    expect(said.join("\n")).not.toContain("taking over");

    // The same directory, plainly abandoned: with no record, its own age is all there is to go by.
    const old = new Date(Date.now() - 60_000);
    utimesSync(dir, old, old);
    const taken = await acquireEngineLock({ dir, owner: { run: "3", pid: process.pid }, env: ciEnv, user: "ci", log });
    expect(taken.owner.run).toBe("3");
    expect(said.join("\n")).toContain("taking over from a holder with no record");
    taken.release();
    expect(existsSync(dir)).toBe(false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the self-test takes back its own residue before it starts", async () => {
  // An engine with state: a network that is there cannot be created again, which is what a cancelled job leaves.
  const networks = new Set([SELFTEST_NETWORK]);
  const containers = new Set([SELFTEST_NAMED, SELFTEST_DEFAULT]);
  const ran: string[] = [];
  const run = async (argv: readonly string[]) => {
    const line = argv.join(" ");
    ran.push(line);
    if (line === `container network create ${SELFTEST_NETWORK}`) {
      if (networks.has(SELFTEST_NETWORK)) return { code: 1, out: "", err: "the network already exists" };
      networks.add(SELFTEST_NETWORK);
    } else if (line === `container network delete ${SELFTEST_NETWORK}`) networks.delete(SELFTEST_NETWORK);
    else if (line.startsWith("container run")) containers.add(argv[argv.indexOf("--name") + 1] ?? "");
    else if (line.includes("delete --force")) containers.delete(argv.at(-1) ?? "");
    return { code: 0, out: "", err: "" };
  };
  await engineSelfTest({
    run,
    kind: "apple",
    env: ciEnv,
    user: "ci",
    port: ports(55301),
    probe: async () => "answers the PostgreSQL handshake (N)",
    pauseMs: 1,
    log: () => {},
  });
  // The residue went before the create, or the create would have failed and the proof with it.
  const firstDelete = ran.indexOf(`container network delete ${SELFTEST_NETWORK}`);
  const create = ran.indexOf(`container network create ${SELFTEST_NETWORK}`);
  expect(firstDelete).toBeGreaterThan(-1);
  expect(firstDelete).toBeLessThan(create);
  expect(ran.filter((line) => line === `container delete --force ${SELFTEST_NAMED}`)).toHaveLength(2);
  // And the proof leaves nothing behind itself.
  expect(networks.has(SELFTEST_NETWORK)).toBe(false);
  expect(containers.size).toBe(0);
});

test("the teardown takes back the names of a run that had a namespace of its own", async () => {
  // A teardown at the start of a run cleans up after a run whose home is gone, and with it the namespace it chose:
  // the names are recognized by their shape, not by a value nobody remembers.
  const namespace = runNamespace();
  const names = installationNames(namespace);
  const engine = residue({
    containers: [names.postgres, names.testDatabase, names.context, `${names.tracePrefix}-query`, "somebody-else"],
    volumes: [names.postgresVolume, "somebody_elses"],
    networks: [namespace, "patrol", SELFTEST_NETWORK],
  });
  const removed = await teardown({ run: engine.run, kind: "apple", env: ciEnv, user: "ci", log: () => {} });
  expect(removed).toEqual([
    `container ${names.postgres}`,
    `container ${names.testDatabase}`,
    `container ${names.context}`,
    `container ${names.tracePrefix}-query`,
    `volume ${names.postgresVolume}`,
    `network ${namespace}`,
    "network patrol",
    `network ${SELFTEST_NETWORK}`,
  ]);
  expect(engine.ran.some((line) => line.includes("somebody"))).toBe(false);
});

test("the teardown takes back the network and the containers a cancelled self-test leaves", async () => {
  const engine = residue({
    containers: [SELFTEST_NAMED, SELFTEST_DEFAULT, "patrol-postgres"],
    networks: [SELFTEST_NETWORK, "patrol"],
  });
  const removed = await teardown({ run: engine.run, kind: "apple", env: ciEnv, user: "ci", log: () => {} });
  expect(removed).toEqual([
    `container ${SELFTEST_NAMED}`,
    `container ${SELFTEST_DEFAULT}`,
    "container patrol-postgres",
    `network ${SELFTEST_NETWORK}`,
    "network patrol",
  ]);
});

/** An engine that answers a diagnosis: one PostgreSQL container, and whatever its databases say. */
function postgresEngine(
  options: { databases?: string; tables?: Record<string, string>; exact?: string; psqlCode?: number } = {},
) {
  const ran: string[] = [];
  const run = async (argv: readonly string[]) => {
    const line = argv.join(" ");
    ran.push(line);
    const sql = argv.at(-1) ?? "";
    if (line.includes("--format {{.Names}}")) return { code: 0, out: "patrol-postgres\n", err: "" };
    if (line.includes(" logs ")) return { code: 0, out: "listening\n", err: "" };
    if (line.includes(" psql ")) {
      if ((options.psqlCode ?? 0) !== 0)
        return { code: options.psqlCode ?? 1, out: "", err: "psql: error: connection to server on socket failed\n" };
      if (sql.includes("pg_database"))
        return { code: 0, out: `${options.databases ?? "patrol\ntracepatrol"}\n`, err: "" };
      if (sql.includes("count(*)")) return { code: 0, out: `${options.exact ?? "121"}\n`, err: "" };
      if (sql.includes("pg_stat_user_tables")) {
        const at = argv.indexOf("-d");
        const database = at < 0 ? "" : (argv[at + 1] ?? "");
        return { code: 0, out: options.tables?.[database] ?? "", err: "" };
      }
    }
    return { code: 0, out: "", err: "" };
  };
  return { ran, run };
}

test("the diagnosis shows the databases and the tables of a PostgreSQL container", async () => {
  const engine = postgresEngine({
    tables: { patrol: "public.users 3\n", tracepatrol: "public.spans 118\npublic.scopes 4\n" },
  });
  const report = await databaseReport(engine.run, (text) => text, "docker", "patrol-postgres");
  expect(report).toContain("# patrol-postgres, patrol");
  expect(report).toContain("public.users 3");
  expect(report).toContain("# patrol-postgres, tracepatrol");
  expect(report).toContain("public.spans 118 (counted 121)");
  expect(report).toContain("public.scopes 4");
  // The exact count is asked for the table of spans, and for nothing else.
  const counted = engine.ran.filter((line) => line.includes("count(*)"));
  expect(counted).toHaveLength(1);
  expect(counted[0]).toContain('"public"."spans"');
  // The superuser's own socket: no password and no URL in any command.
  for (const line of engine.ran) {
    expect(line).not.toContain("://");
    expect(line).not.toContain("PASSWORD");
  }
});

test("a database or a table whose name carries a secret is redacted like the rest", async () => {
  const { home, secret } = installation();
  try {
    const engine = postgresEngine({ databases: `${secret}\n`, tables: { [secret]: `public.${secret} 2\n` } });
    const report = await failureDiagnostics(home, engine.run, undefined, { kind: "docker" });
    expect(report).toContain("# patrol-postgres, [redacted]");
    expect(report).not.toContain(secret);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("the databases are read after the logs of the containers", async () => {
  const { home } = installation();
  try {
    const engine = postgresEngine({ tables: { patrol: "public.users 3\n" } });
    const report = await failureDiagnostics(home, engine.run, undefined, { kind: "docker" });
    const logs = report.indexOf("$ docker logs --tail 80 patrol-postgres");
    const tables = report.indexOf("# patrol-postgres, patrol");
    expect(logs).toBeGreaterThan(-1);
    expect(tables).toBeGreaterThan(logs);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a psql that does not answer is said, and never breaks the diagnosis", async () => {
  const { home } = installation();
  try {
    const engine = postgresEngine({ psqlCode: 1 });
    const report = await failureDiagnostics(home, engine.run, undefined, { kind: "docker" });
    expect(report).toContain("# patrol-postgres: psql did not answer:");
    expect(report).toContain("connection to server on socket failed");
    // The rest of the diagnosis is still there: a section that fails is dropped, it does not replace the failure.
    expect(report).toContain("$ docker ps -a");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
