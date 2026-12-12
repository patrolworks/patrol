/**
 * The public lane of the install: which commands a case runs, with what environment, and what their output has to say.
 * A release is validated at the published pins and reads nothing local; a pull request installs the checkout under
 * test as the base and the public `main` of the modules; the manager is the one the platform job earned.
 */
import { expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  basePin,
  childBudget,
  configuredSets,
  diagnose,
  doctorExcuses,
  engineResidue,
  FIRST_USER_ROLE,
  firstUserName,
  firstUserPassword,
  firstUserStep,
  inventory,
  linuxCase,
  linuxSteps,
  managerProblem,
  markerOf,
  omniDoctorExcuses,
  pairingGaps,
  profileVerdict,
  recorded,
  redactRunOutput,
  revisionsOf,
  SHELL_USERNAME,
  sandboxBlocker,
  secretValues,
  sentinelArgv,
  sentinelPath,
  sentinelStatement,
  verdict,
  withModules,
} from "./linux.ts";

const REGISTRY = { release: { modules: { omnipatrol: { sha: "a".repeat(40) } } } };
const base = {
  root: "/checkout/patrol",
  home: "/tmp/home",
  manager: "platform" as const,
  release: false,
  case: linuxCase("base", ""),
};

test("a case names its modules, and a matrix that disagrees with it is refused", () => {
  expect(linuxCase("base", "")).toEqual({ name: "base", modules: [] });
  // A case named without its modules is the case's own list: a release matrix may name only the case.
  expect(linuxCase("omnipatrol", "")).toEqual({ name: "omnipatrol", modules: ["omnipatrol"] });
  expect(linuxCase("all", "")).toEqual({
    name: "all",
    modules: ["omnipatrol", "tracepatrol", "contextpatrol"],
  });
  expect(linuxCase("omnipatrol", "omnipatrol").modules).toEqual(["omnipatrol"]);
  expect(linuxCase("all", "omnipatrol,tracepatrol,contextpatrol").modules).toHaveLength(3);
  expect(() => linuxCase("nonsense", "")).toThrow("is not a case of this workflow");
  expect(() => linuxCase("base", "omnipatrol")).toThrow("the base alone");
  expect(() => linuxCase("omnipatrol", "tracepatrol")).toThrow(
    "installs omnipatrol, and the matrix asked for tracepatrol",
  );
  expect(() => linuxCase("base", "patrol")).toThrow("is not a module of this installation");
});

test("a release reads the published pins, and nothing else reads a pin at all", () => {
  expect(revisionsOf(["omnipatrol"], false, REGISTRY)).toEqual({ omnipatrol: "main" });
  expect(revisionsOf(["omnipatrol"], true, REGISTRY)).toEqual({ omnipatrol: "a".repeat(40) });
  expect(() => revisionsOf(["tracepatrol"], true, REGISTRY)).toThrow("release.modules.tracepatrol.sha");
});

test("a pull request installs the checkout under test through its own explicit ref", () => {
  const remote = "/tmp/remote.git";
  const [first] = linuxSteps({ ...base, remote, case: linuxCase("base", "") });
  expect(first?.env.PATROL_INSTALL_REMOTE_PATROL).toBe(remote);
  // Without a remote of its own the checkout is used as it is (the caller is expected to have prepared one).
  expect(linuxSteps({ ...base, case: linuxCase("base", "") })[0]?.env.PATROL_INSTALL_REMOTE_PATROL).toBe(base.root);
});

test("a pull request installs the checkout under test and the public main of the modules", () => {
  const steps = linuxSteps({ ...base, case: linuxCase("all", "omnipatrol,tracepatrol,contextpatrol") });
  const env = steps[0]?.env ?? {};
  expect(env.PATROL_INSTALL_HEAD).toBe("1");
  expect(env.PATROL_INSTALL_REMOTE_PATROL).toBe("/checkout/patrol");
  expect(env.PATROL_SERVICE_MANAGER).toBeUndefined();
  // The manager the platform job earned, when it is the deploy's own supervised processes.
  expect(
    linuxSteps({ ...base, manager: "foreground", case: linuxCase("base", "") })[0]?.env.PATROL_SERVICE_MANAGER,
  ).toBe("foreground");
});

test("a module caller keeps its pins and its local remotes", () => {
  const before = { ...process.env };
  try {
    process.env.PATROL_LINUX_PINNED = "1";
    process.env.PATROL_INSTALL_REMOTE_PATROL = "/base.git";
    process.env.PATROL_INSTALL_REMOTE_OMNIPATROL = "/omnipatrol.git";
    const env = linuxSteps({ ...base, case: linuxCase("omnipatrol", "omnipatrol") })[0]?.env ?? {};
    expect(env.PATROL_INSTALL_HEAD).toBeUndefined();
    expect(env.PATROL_INSTALL_REMOTE_PATROL).toBe("/base.git");
    expect(env.PATROL_INSTALL_REMOTE_OMNIPATROL).toBe("/omnipatrol.git");
  } finally {
    for (const key of Object.keys(process.env)) if (!(key in before)) delete process.env[key];
    Object.assign(process.env, before);
  }
});

test("a release validation installs the pins and no checkout at all", () => {
  const [first] = linuxSteps({
    ...base,
    release: true,
    case: linuxCase("all", "omnipatrol,tracepatrol,contextpatrol"),
  });
  expect(first?.env.PATROL_INSTALL_HEAD).toBeUndefined();
  expect(first?.env.PATROL_INSTALL_REMOTE_PATROL).toBeUndefined();
});

test("waiting is proved only without the bridge; with it, the context doctor proves ok after the sync", () => {
  const steps = linuxSteps({
    ...base,
    release: true,
    case: linuxCase("all", "omnipatrol,tracepatrol,contextpatrol"),
  });
  const labels = steps.map((step) => step.label);
  // With omnipatrol installed its bridge syncs the mirrors first, so no `waiting` step exists in this case: the
  // mirror is already there by the time contextpatrol installs.
  expect(labels).not.toContain("doctor contextpatrol before the bridge syncs");
  const okAt = labels.indexOf("doctor contextpatrol after the bridge syncs");
  expect(okAt).toBeGreaterThan(labels.indexOf("doctor after the modules"));
  expect(steps[okAt]?.expect).toBe("module-ok");
  // OmniPatrol's own doctor also runs directly, so its lines are judged one by one instead of collapsed.
  expect(steps[labels.indexOf("doctor omnipatrol (direct)")]?.expect).toBe("omni-doctor");
  // Context alone has no bridge to sync from: `waiting` is deterministic exactly here.
  const alone = linuxSteps({ ...base, release: true, case: linuxCase("contextpatrol", "contextpatrol") });
  const waitingAt = alone.map((step) => step.label).indexOf("doctor contextpatrol before the bridge syncs");
  expect(waitingAt).toBeGreaterThan(
    alone.map((step) => step.label).indexOf("install contextpatrol from the installed base"),
  );
  expect(alone[waitingAt]?.expect).toBe("waiting");
  expect(alone.map((step) => step.label)).not.toContain("doctor contextpatrol after the bridge syncs");
  expect(alone.map((step) => step.label)).not.toContain("doctor omnipatrol (direct)");
});

test("a case is checked, installed, checked again, reinstalled, doctored, reduced to the base, and checked again", () => {
  const steps = linuxSteps({ ...base, case: linuxCase("tracepatrol", "tracepatrol") });
  expect(steps.map((step) => [step.label, step.expect])).toEqual([
    ["check before the install", "pending"],
    ["install", "installed"],
    ["first user", "user"],
    ["check after the install", "clean"],
    ["install again", "installed"],
    ["doctor", "doctor"],
    ["remove tracepatrol", "removed"],
    ["check after the removals", "pending"],
  ]);
  // Every step is the deploy's own command, except the first user, which is the shell's CLI (the path the deploy's
  // `setup` runs too) and is asserted on its own above.
  expect(
    steps
      .filter((step) => step.label !== "first user")
      .every((step) => step.argv[0] === "/checkout/patrol/deploy/deploy.sh"),
  ).toBe(true);
  // The base alone is not removed: `remove` refuses it, and a case with no module has nothing to remove.
  const alone = linuxSteps({ ...base, case: linuxCase("base", "") });
  expect(alone.map((step) => step.label)).toEqual([
    "check before the install",
    "install",
    "first user",
    "check after the install",
    "install again",
    "doctor",
  ]);
});

test("a pending check is one that names a blocking item, not one that crashed", () => {
  const [pending] = linuxSteps({ ...base, case: linuxCase("base", "") });
  if (!pending) throw new Error("the plan has no first step");
  expect(verdict(pending, { code: 1, out: "BLOCKING install:patrol: Install patrol" })).toBeNull();
  expect(verdict(pending, { code: 0, out: "nothing is missing" })).toContain("expected exit 1");
  expect(verdict(pending, { code: 1, out: "error: boom" })).toBe("no blocking item was named");
});

test("a clean check is one that says nothing is missing, and the optional items a runner cannot have are excused", () => {
  const [, , , clean] = linuxSteps({ ...base, case: linuxCase("omnipatrol", "omnipatrol") });
  if (!clean) throw new Error("the plan has no check after the install");
  expect(verdict(clean, { code: 0, out: "nothing is missing" })).toBeNull();
  expect(verdict(clean, { code: 0, out: "optional platform:arch: x86_64\n" })).toBeNull();
  expect(verdict(clean, { code: 1, out: "BLOCKING omnipatrol.setup: run its setup" })).toContain("still missing");
});

test("the doctor passes unless something it cannot excuse failed", () => {
  const doctor = linuxSteps({ ...base, case: linuxCase("omnipatrol", "omnipatrol") }).find(
    (step) => step.expect === "doctor",
  );
  if (!doctor) throw new Error("the plan has no doctor");
  expect(verdict(doctor, { code: 0, out: "ok shell.login\nok shell.modules" })).toBeNull();
  expect(verdict(doctor, { code: 1, out: "FAIL shell.login: refused" })).toContain("the doctor failed");
});

test("the only excuse is the sandbox cause of OmniPatrol, on x86_64, and nothing else on arm64", () => {
  const doctor = linuxSteps({ ...base, case: linuxCase("omnipatrol", "omnipatrol") }).find(
    (step) => step.expect === "doctor",
  );
  if (!doctor) throw new Error("the plan has no doctor");
  const x64 = doctorExcuses("x64");
  const arm = doctorExcuses("arm64");
  // x86_64 cannot build an arm64 sandbox: the causes the module reports for it are excused, one by one.
  for (const cause of [
    "FAIL omnipatrol.doctor: FAIL  the gateway answers",
    "FAIL omnipatrol.doctor: FAIL  the gateway speaks mTLS",
    "FAIL omnipatrol.doctor: FAIL  the gateway service is not installed",
    "FAIL omnipatrol.doctor: FAIL  the image is here",
  ])
    expect(verdict(doctor, { code: 1, out: cause }, x64)).toContain("excused");
  expect(arm).toEqual([]);
  // Any other failure of the same module is not excused on either architecture: a database, a port or a token that
  // is missing has nothing to do with the sandbox.
  for (const [arch, excuses] of [
    ["x64", x64],
    ["arm64", arm],
  ] as const) {
    for (const cause of [
      "FAIL omnipatrol.doctor: FAIL  the configuration is there",
      "FAIL omnipatrol.doctor: the database refused the connection",
      "FAIL tracepatrol.doctor: FAIL  the gateway answers",
    ])
      expect([arch, verdict(doctor, { code: 1, out: cause }, excuses)]).toEqual([arch, `the doctor failed: ${cause}`]);
  }
  // The x86_64 excuse does not hide a missing gateway on arm64 either; there the cause is a real failure.
  expect(verdict(doctor, { code: 1, out: "FAIL omnipatrol.doctor: FAIL  the gateway answers" }, arm)).toContain(
    "the doctor failed",
  );
});

test("the direct omnipatrol doctor forgives only the sandbox lines, line by line", () => {
  const step = linuxSteps({
    ...base,
    release: true,
    case: linuxCase("all", "omnipatrol,tracepatrol,contextpatrol"),
  }).find((candidate) => candidate.expect === "omni-doctor");
  if (!step) throw new Error("the plan has no direct omnipatrol doctor");
  const healthy = "PASS  bridge heartbeat: 1s old (limit 90s = 3 × poll_seconds), mode full\nPASS  database schema";
  expect(verdict(step, { code: 0, out: healthy }, [], omniDoctorExcuses("x64"))).toBeNull();
  const sandbox = `${healthy}\nFAIL  openshell: the gateway answers\nFAIL  sandbox image: x, locked y`;
  expect(verdict(step, { code: 1, out: sandbox }, [], omniDoctorExcuses("x64"))).toBeNull();
  expect(verdict(step, { code: 1, out: sandbox }, [], omniDoctorExcuses("arm64"))).toContain(
    "the omnipatrol doctor failed",
  );
  const broken = `${healthy}\nFAIL  bridge heartbeat: no heartbeat`;
  expect(verdict(step, { code: 1, out: broken }, [], omniDoctorExcuses("x64"))).toContain("bridge heartbeat");
  expect(verdict(step, { code: 1, out: "boom" }, [], omniDoctorExcuses("x64"))).toContain("did not run");
});

test("a case configures exactly the modules it has installed plus the next one", () => {
  const all = ["omnipatrol", "tracepatrol", "contextpatrol"];
  // A development lane configures the case once and the first install brings it whole.
  expect(configuredSets(all, false)).toEqual([all]);
  expect(configuredSets([], false)).toEqual([[]]);
  // A release installs the base first, then one module at a time through the base: the deploy refuses a module that is
  // configured and not installed, so the configuration never runs ahead of what is on disk.
  expect(configuredSets(all, true)).toEqual([["omnipatrol"], ["omnipatrol", "tracepatrol"], all]);
  expect(configuredSets([], true)).toEqual([]);
});

test("what the engine still holds is read after the teardown, by the family's names", () => {
  const containers = "patrol-postgres\ne2eabc123-shell\nsomeone-elses-db\n";
  const volumes = "patrol_postgres\ne2eabc123_tracepatrol\npostgres-data\n";
  const networks = "patrol\ne2eabc123\nbridge\nhost\n";
  // Everything of the family and of this job's namespaces is a residue of the run; another container is not.
  expect(engineResidue(containers, volumes, networks)).toEqual([
    "patrol-postgres",
    "e2eabc123-shell",
    "patrol_postgres",
    "e2eabc123_tracepatrol",
    "patrol",
    "e2eabc123",
  ]);
  expect(engineResidue("", "", "")).toEqual([]);
});

test("the installation record is read whole, so a second install can be proved to change nothing", () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-linux-plan-"));
  try {
    expect(recorded(home)).toEqual({});
    mkdirSync(join(home, ".patrol", "installed"), { recursive: true });
    writeFileSync(join(home, ".patrol", "installed", "patrol.json"), '{"sha":"abc"}');
    writeFileSync(join(home, ".patrol", "installed", "omnipatrol.json"), '{"sha":"def"}');
    expect(recorded(home)).toEqual({
      "omnipatrol.json": '{"sha":"def"}',
      "patrol.json": '{"sha":"abc"}',
    });
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a machine of the wrong architecture is told why the sandbox cannot be built, and never gets a fake one", () => {
  // x64: reported by the module itself as an optional pending item, and excused by the job. Nothing to block.
  expect(sandboxBlocker(["omnipatrol"], "x64", { openshellGateway: false })).toBeNull();
  // arm64 without the gateway the image build needs: a blocker that names the package, not a workaround.
  expect(sandboxBlocker(["omnipatrol"], "arm64", { openshellGateway: false })).toContain("openshell-gateway");
  expect(sandboxBlocker(["omnipatrol"], "arm64", { openshellGateway: true })).toBeNull();
  // A case without the module has no sandbox to build.
  expect(sandboxBlocker(["tracepatrol"], "arm64", { openshellGateway: false })).toBeNull();
});

test("the base is proved against its own published pin", () => {
  const registry = { release: { modules: { patrol: { sha: "b".repeat(40) } } } };
  expect(basePin(registry)).toBe("b".repeat(40));
  expect(() => basePin({ release: { modules: {} } })).toThrow("release.modules.patrol.sha");
});

test("a release installs the modules with the base it installed, after the base came from its pin", () => {
  const steps = linuxSteps({ ...base, release: true, case: linuxCase("omnipatrol", "") });
  expect(steps.map((step) => step.label)).toEqual([
    "check before the install",
    "install",
    "first user",
    "check after the install",
    "install again",
    "doctor",
    "install omnipatrol from the installed base",
    "check after the modules",
    "rotate omnipatrol",
    "doctor after the modules",
    "doctor omnipatrol (direct)",
    "remove omnipatrol",
    "check after the removals",
  ]);
  // The module is installed by the base in `~/.patrol/current`, not by the checkout of this job.
  const byBase = steps.find((step) => step.label === "install omnipatrol from the installed base");
  expect(byBase?.argv).toEqual([join("/tmp/home", ".patrol/current/patrol/deploy/deploy.sh"), "install", "omnipatrol"]);
  // Nothing of a development head reaches a release.
  for (const step of steps) {
    expect(step.env.PATROL_INSTALL_HEAD).toBeUndefined();
    expect(step.env.PATROL_INSTALL_REMOTE_PATROL).toBeUndefined();
  }
});

test("pairing is expected only where an installed module offers the integration", () => {
  const omni = { id: "omnipatrol", uses: [{ name: "context", secret: "CONTEXT_TOKEN" }] };
  const context = { id: "contextpatrol", offers: [{ name: "context" }] };
  // OmniPatrol alone: no provider for `context` is installed, so no token is owed — and none is reported missing.
  expect(pairingGaps([omni], () => "")).toEqual([]);
  // The family: the provider is there, so the consumer owes the token, by name.
  expect(pairingGaps([omni, context], () => "")).toEqual(["PATROL_OMNIPATROL_CONTEXT_TOKEN"]);
  expect(pairingGaps([omni, context], () => "PATROL_OMNIPATROL_CONTEXT_TOKEN=abc\n")).toEqual([]);
  // An empty value is not a pairing.
  expect(pairingGaps([omni, context], () => "PATROL_OMNIPATROL_CONTEXT_TOKEN=\n")).toEqual([
    "PATROL_OMNIPATROL_CONTEXT_TOKEN",
  ]);
  // After the provider is removed, the token is no longer required: there is no provider to have issued it, and the
  // deploy's own unpairing is what removes it — the check must not ask for what nothing offers.
  expect(pairingGaps([omni], () => "")).toEqual([]);
});

test("the secrets a diagnosis has to hide are the ones the installation wrote", () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-linux-secrets-"));
  try {
    mkdirSync(join(home, ".config/patrol"), { recursive: true });
    writeFileSync(join(home, ".config/patrol", "patrol-secrets.env"), "PATROL_APP_ID=1\n");
    writeFileSync(join(home, ".config/patrol", "omnipatrol-secrets.env"), "PATROL_OMNIPATROL_READ_TOKEN=t0ken\n");
    expect(secretValues(home).sort()).toEqual(["1", "t0ken"]);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a diagnosis names the containers and the unit logs, and survives an engine that does not answer", async () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-linux-diag-"));
  try {
    mkdirSync(join(home, ".patrol", "logs"), { recursive: true });
    writeFileSync(join(home, ".patrol", "logs", "shell.log"), "listening\n");
    writeFileSync(join(home, ".config/patrol"), "");
  } catch {
    // the config folder is made below when it is needed
  }
  try {
    mkdirSync(join(home, ".config/patrol"), { recursive: true });
    writeFileSync(
      join(home, ".config/patrol", "patrol-secrets.env"),
      "PATROL_SHELL_DATABASE_URL=postgres://u:password@h/db\n",
    );
    const seen: string[] = [];
    const report = await diagnose(home, "docker", async (argv) => {
      seen.push(argv.join(" "));
      if (argv[1] === "ps") return { code: 0, out: "patrol-postgres\nsomething-else\n", err: "" };
      if (argv[1] === "logs") return { code: 0, out: "the db says password\n", err: "" };
      return { code: 1, out: "", err: "" };
    });
    expect(report).toContain("containers: patrol-postgres");
    expect(report).not.toContain("something-else");
    expect(report).toContain("shell.log");
    expect(report).toContain("listening");
    expect(report).not.toContain("password");
    expect(seen[1]).toBe("docker logs --tail 40 patrol-postgres");
    // An engine that does not answer says so instead of failing the diagnosis.
    const silent = await diagnose(home, "docker", async () => ({ code: 1, out: "", err: "no engine" }));
    expect(silent).toContain("did not list its containers");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a release configures each module with its local backend, incrementally", () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-linux-release-settings-"));
  try {
    mkdirSync(join(home, ".config/patrol"), { recursive: true });
    const config = {
      version: 1,
      instance: "install-e2e",
      state_dir: join(home, ".patrol"),
      postgres: { port: 55441, test_port: 55451 },
      shell: { port: 32411 },
      github: { owner: "patrol-ci" },
      deploy: { operators: ["ci"], required_checks: [] },
      repositories: { "patrol-ci/example": { operators: ["ci"], required_checks: [] } },
      modules: {},
    };
    writeFileSync(join(home, ".config/patrol", "patrol.yaml"), `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
    // The release lane adds one module at a time, through the same helper `prepareHome` uses.
    for (const set of [["omnipatrol"], ["omnipatrol", "tracepatrol"], ["omnipatrol", "tracepatrol", "contextpatrol"]]) {
      withModules(home, set);
      const written = JSON.parse(readFileSync(join(home, ".config/patrol", "patrol.yaml"), "utf8")) as {
        modules: Record<
          string,
          { repositories?: Record<string, { backend: { kind: string; path: string; branch: string } }> }
        >;
      };
      expect(Object.keys(written.modules)).toEqual(set);
      // No GitHub route anywhere: every configured repository of every module is local, and nothing asks for the App.
      for (const section of Object.values(written.modules) as {
        repositories?: Record<string, { backend: { kind: string } }>;
      }[])
        for (const entry of Object.values(section.repositories ?? {})) expect(entry.backend.kind).toBe("local");
      const text = readFileSync(join(home, ".config/patrol", "patrol.yaml"), "utf8");
      expect(text).not.toContain("PATROL_OMNIPATROL_APP_");
      expect(text).not.toContain('"kind": "github"');
      const omni = written.modules.omnipatrol?.repositories?.["patrol-ci/example"]?.backend;
      // The final configuration is the LOCAL backend, not an empty one: an empty section is what made `pending` ask for
      // a GitHub App in the hosted run.
      expect(omni?.kind).toBe("local");
      expect(omni?.branch).toBe("main");
      expect(omni?.path).toBe(join(home, "repository"));
      expect(omni?.path.startsWith("/")).toBe(true);
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("the modules are added to a home's configuration only through the contract", () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-linux-modules-"));
  try {
    mkdirSync(join(home, ".config/patrol"), { recursive: true });
    const config = {
      version: 1,
      instance: "install-e2e",
      state_dir: join(home, ".patrol"),
      postgres: { port: 55432 },
      shell: { port: 32100 },
      github: { owner: "patrol-ci" },
      deploy: { operators: ["ci"], required_checks: [] },
      repositories: { "patrol-ci/example": { operators: ["ci"], required_checks: [] } },
      modules: {},
    };
    writeFileSync(join(home, ".config/patrol", "patrol.yaml"), `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
    withModules(home, ["omnipatrol", "tracepatrol"]);
    const written = JSON.parse(readFileSync(join(home, ".config/patrol", "patrol.yaml"), "utf8")) as {
      modules: Record<string, unknown>;
      shell: { port: number };
    };
    expect(Object.keys(written.modules)).toEqual(["omnipatrol", "tracepatrol"]);
    // The rest of the configuration is what it was.
    expect(written.shell.port).toBe(32100);
    // A configuration the contract refuses is never written.
    expect(() => withModules(home, ["not-a-module"])).toThrow();
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a sentinel is one row of this run's own, written and read as a statement file", () => {
  const marker = markerOf(new Uint8Array([0xab, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde]));
  expect(marker).toBe("ab123456789abcde");
  expect(markerOf()).toMatch(/^[0-9a-f]{16}$/);
  // The statement is the run's own and never another's, and it never receives user text.
  expect(sentinelStatement(marker, "write")).toContain(`values ('${marker}')`);
  expect(sentinelStatement(marker, "write")).toContain("create table if not exists patrol_e2e_sentinel");
  expect(sentinelStatement(marker, "read")).toBe(
    "select count(*) from patrol_e2e_sentinel where marker = 'ab123456789abcde'",
  );
  expect(() => sentinelStatement("not-hex", "read")).toThrow("sixteen hexadecimal");
  // psql reads the statement from the installation's own folder, on the container's socket, against the module's
  // database, with no password anywhere in the argv.
  const file = sentinelPath("/tmp/home", marker, "read");
  expect(file).toBe(`/tmp/home/.patrol/backups/sentinel-read-${marker}.sql`);
  const argv = sentinelArgv({ cli: "docker", postgres: "patrol-postgres" }, "omnipatrol", file);
  expect(argv.slice(0, 4)).toEqual(["docker", "exec", "patrol-postgres", "psql"]);
  expect(argv).toContain("omnipatrol");
  expect(argv.at(-1)).toBe(`/backups/sentinel-read-${marker}.sql`);
  expect(argv.join(" ")).not.toMatch(/password|PGPASSWORD/i);
});

test("the sentinel is looked for again after the module is reinstalled by its pin", () => {
  const markers = { omnipatrol: "0".repeat(16) };
  const engine = { cli: "docker", postgres: "e2eabc-postgres" };
  const release = linuxSteps({ ...base, release: true, engine, markers, case: linuxCase("omnipatrol", "") });
  const labels = release.map((step) => [step.label, step.expect]);
  const write = labels.findIndex(([label]) => label === "write the sentinel of omnipatrol");
  const remove = labels.findIndex(([label]) => label === "remove omnipatrol");
  const reinstall = labels.findIndex(([label]) => label === "reinstall omnipatrol");
  const read = labels.findIndex(([label]) => label === "read the sentinel of omnipatrol");
  // Written while it runs, removed (not purged), installed again by the installed base, and found again.
  expect(write).toBeGreaterThan(-1);
  expect(write).toBeLessThan(remove);
  expect(remove).toBeLessThan(reinstall);
  expect(reinstall).toBeLessThan(read);
  expect(release[reinstall]?.argv).toEqual([
    "/tmp/home/.patrol/current/patrol/deploy/deploy.sh",
    "install",
    "omnipatrol",
  ]);
  expect(labels.find(([label]) => label === "remove omnipatrol")?.[1]).toBe("removed");
  // The statement travels with the step, and psql answers one row for it.
  expect(release[write]?.write?.text).toContain("insert into patrol_e2e_sentinel");
  expect(release[read]?.write?.text).toContain("select count(*)");
  expect(verdict(release[read]!, { code: 0, out: "1\n" })).toBeNull();
  expect(verdict(release[read]!, { code: 0, out: "0\n" })).toContain("not in its database");
  // A database that was dropped answers with an error, and that is a failure, not an absence.
  expect(verdict(release[read]!, { code: 1, out: 'ERROR: relation "patrol_e2e_sentinel" does not exist' })).toContain(
    "the sentinel is not in its database",
  );
  // A development lane reinstalls through the workspace, which is the code under test.
  const dev = linuxSteps({ ...base, engine, markers, case: linuxCase("omnipatrol", "") });
  expect(dev.find((step) => step.label === "reinstall omnipatrol")?.argv[0]).toBe("/checkout/patrol/deploy/deploy.sh");
});

test("an engine that does not answer its listings is a failure, never an empty engine", async () => {
  const answering = await inventory(
    async (argv) => ({ code: 0, out: argv.includes("volume") ? "patrol_postgres\n" : "", err: "" }),
    "docker",
  );
  expect(answering.problems).toEqual([]);
  expect(answering.volumes).toBe("patrol_postgres\n");

  const silent = await inventory(async (argv) => ({ code: 1, out: "", err: `Cannot connect: ${argv[1]}` }), "docker");
  expect(silent.problems).toEqual([
    "docker ps -a --format {{.Names}}: Cannot connect: ps",
    "docker volume ls --format {{.Name}}: Cannot connect: volume",
    "docker network ls --format {{.Name}}: Cannot connect: network",
  ]);
  // The residue of silence is nothing, which is exactly why the problems are what fail the job.
  expect(engineResidue(silent.containers, silent.volumes, silent.networks)).toEqual([]);
});

test("the first user is created by the shell's own command, with the password on stdin and never in the argv", () => {
  const step = firstUserStep(base);
  const [bun, cli, verb, sub, name, role] = step.argv;
  expect(bun).toBe(process.execPath);
  expect(cli).toBe("/tmp/home/.patrol/current/patrol/apps/shell/src/cli.ts");
  expect([verb, sub, role]).toEqual(["user", "add", FIRST_USER_ROLE]);
  expect(name).toMatch(SHELL_USERNAME);
  expect(step.expect).toBe("user");
  expect(step.env).toEqual({ HOME: "/tmp/home" });
  // The password travels on stdin only: it is not an argument, and no line the runner prints may contain it.
  const password = (step.stdin ?? "").trim();
  expect(password.length).toBeGreaterThanOrEqual(32);
  expect(step.argv.join(" ")).not.toContain(password);
  expect(JSON.stringify(step.env)).not.toContain(password);
  // Two runs never share a name or a password.
  const other = firstUserStep(base);
  expect(other.argv[4]).not.toBe(name);
  expect((other.stdin ?? "").trim()).not.toBe(password);
});

test("a name outside the shell's rule is refused here, before the shell is asked", () => {
  expect(() => firstUserName(new Uint8Array([0x00]))).not.toThrow();
  expect(firstUserName(new Uint8Array([0xab, 0xcd])).startsWith("pilot")).toBe(true);
  expect(firstUserPassword(new Uint8Array([1, 2])).length).toBe(4);
  // A password made of bytes is hex: never empty, never a quote, never a newline of its own.
  expect(firstUserPassword()).toMatch(/^[0-9a-f]{48}$/);
});

test("a check is not clean while the shell has no user: first-user is never excused", () => {
  const check = linuxSteps({ ...base, case: linuxCase("base", "") }).find(
    (step) => step.label === "check after the install",
  );
  if (!check) throw new Error("the plan has no check after the install");
  const answer = {
    code: 1,
    out: "FAIL first user: The shell has no user\nBLOCKING shell:first-user: The shell has no user (patrol setup)",
  };
  // With and without the architecture's excuses: the absence of a user is never an architecture.
  expect(verdict(check, answer)).toContain("still missing");
  expect(verdict(check, answer, doctorExcuses("x64"))).toContain("still missing");
});

test("the first user comes after the install and before the check that has to be clean", () => {
  for (const release of [false, true]) {
    const labels = linuxSteps({ ...base, release, case: linuxCase("omnipatrol", "") }).map((step) => step.label);
    expect([release, labels.indexOf("first user")]).toEqual([release, 2]);
    expect([release, labels.indexOf("check after the install")]).toEqual([release, 3]);
  }
});

test("a manager demanded is the manager proven, and foreground never passes for systemd", () => {
  expect(managerProblem("foreground", "")).toBeNull();
  expect(managerProblem("platform", "")).toBeNull();
  expect(managerProblem("platform", "systemd")).toBeNull();
  expect(managerProblem("foreground", "systemd")).toContain("does not prove systemd");
  expect(managerProblem("platform", "launchd")).toContain("not a manager this job knows");
});

test("a reinstall configures only the modules that are back, plus its own", () => {
  const all = linuxCase("all", "");
  const steps = linuxSteps({
    ...base,
    release: true,
    case: all,
    markers: Object.fromEntries(all.modules.map((id) => [id, "0".repeat(16)])),
  });
  const reinstalls = steps.filter((step) => step.label.startsWith("reinstall "));
  expect(reinstalls.map((step) => [step.label, step.modules])).toEqual([
    ["reinstall omnipatrol", ["omnipatrol"]],
    ["reinstall tracepatrol", ["omnipatrol", "tracepatrol"]],
    ["reinstall contextpatrol", ["omnipatrol", "tracepatrol", "contextpatrol"]],
  ]);
  // At every point of the reinstall, what is configured is exactly what is installed: a module that was removed and is
  // not back yet is never left in the configuration — that is what the deploy refuses by name.
  const installed = new Set<string>();
  for (const step of reinstalls) {
    const configured = new Set(step.modules ?? []);
    for (const id of configured) expect(installed.has(id) || id === step.label.replace("reinstall ", "")).toBe(true);
    installed.add(step.label.replace("reinstall ", ""));
  }
});

test("the all case, after its removals, reinstalls without a module configured that is not installed", () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-linux-reinstall-"));
  try {
    mkdirSync(join(home, ".config/patrol"), { recursive: true });
    const config = {
      version: 1,
      instance: "install-e2e",
      state_dir: join(home, ".patrol"),
      postgres: { port: 55441, test_port: 55451 },
      shell: { port: 32411 },
      github: { owner: "patrol-ci" },
      deploy: { operators: ["ci"], required_checks: [] },
      repositories: { "patrol-ci/example": { operators: ["ci"], required_checks: [] } },
      modules: {},
    };
    writeFileSync(join(home, ".config/patrol", "patrol.yaml"), `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
    // The case installed all three and then removed them; the reinstall brings them back one at a time.
    const { modules: _ignored, ...rest } = config;
    void _ignored;
    void rest;
    withModules(home, ["omnipatrol", "tracepatrol", "contextpatrol"]);
    for (const step of linuxSteps({ ...base, release: true, case: linuxCase("all", "") })) {
      if (step.modules !== undefined) withModules(home, step.modules);
      if (!step.label.startsWith("reinstall ") && step.modules === undefined) continue;
      const written = JSON.parse(readFileSync(join(home, ".config/patrol", "patrol.yaml"), "utf8")) as {
        modules: Record<string, unknown>;
      };
      const installed = new Set(
        Object.keys(written.modules).filter((id) => existsSync(join(home, ".patrol", "installed", `${id}.json`))),
      );
      for (const id of Object.keys(written.modules))
        expect([id, installed.has(id) || id === step.label.replace("reinstall ", "")]).toEqual([id, true]);
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a full case is the gate, and a partial or blocked one ends green with its own annotation", () => {
  expect(profileVerdict("full")).toEqual({ annotation: null, message: null });
  expect(profileVerdict("partial").annotation).toBe("warning");
  expect(profileVerdict("partial").message).toContain("not a gate");
  expect(profileVerdict("blocked").annotation).toBe("notice");
  expect(profileVerdict("blocked").message).toContain("needs a tool the runner does not have");
  // A word the workflow did not define is a mistake, not a case to run.
  expect(() => profileVerdict("diagnostic")).toThrow("is not a profile of this matrix");
});

test("a sandbox the runner cannot build is a failure unless the matrix declared the case blocked", () => {
  // The decision lives in the lane; this is the rule it follows, stated where the matrix is: blocked cases never reach
  // an install, and a full case with the same cause is a red job.
  const cause = sandboxBlocker(["omnipatrol"], "arm64", { openshellGateway: false });
  expect(cause).toContain("openshell-gateway");
  expect(profileVerdict("blocked").annotation).toBe("notice");
  expect(profileVerdict("full").annotation).toBeNull();
  // x64 is excused by the doctor, not blocked: the case runs and its profile is partial.
  expect(sandboxBlocker(["omnipatrol"], "x64", { openshellGateway: false })).toBeNull();
  expect(profileVerdict("partial").annotation).toBe("warning");
});

test("the child of a step gets the matrix's minutes less a margin, and never a fixed number", () => {
  // A case's budget from the matrix, less two minutes for the diagnosis after it.
  expect(childBudget(45 * 60_000, 45)).toBe(43 * 60_000);
  expect(childBudget(45 * 60_000, 20)).toBe(18 * 60_000);
  // The step's own budget is a ceiling, and nothing goes below a minute.
  expect(childBudget(5 * 60_000, 45)).toBe(5 * 60_000);
  expect(childBudget(45 * 60_000, 0)).toBe(45 * 60_000);
  expect(childBudget(60_000, 1)).toBe(60_000);
  // The margin leaves room, and the child is always inside the step.
  for (const minutes of [10, 20, 25, 30, 45]) expect(childBudget(45 * 60_000, minutes)).toBeLessThan(minutes * 60_000);
});

test("what a step writes for the job is redacted with the same policy as its console", () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-linux-redact-"));
  try {
    mkdirSync(join(home, ".config/patrol"), { recursive: true });
    const token = "synthetic-value-for-the-test";
    writeFileSync(join(home, ".config/patrol", "tracepatrol-secrets.env"), `PATROL_TRACEPATROL_TOKEN=${token}\n`);
    // A known value, a secret-shaped header and a URL password: every form the family's policy knows.
    const text = `token=${token}\nauthorization: Bearer ${token}\ndb=postgres://u:${token}@host/db`;
    const redacted = redactRunOutput(home, text);
    expect(redacted).not.toContain(token);
    expect(redacted).toContain("redacted");
    // Nothing secret in it means nothing changed.
    expect(redactRunOutput(home, "ok shell.login")).toBe("ok shell.login");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
