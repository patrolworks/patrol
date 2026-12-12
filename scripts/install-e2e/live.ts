#!/usr/bin/env bun
/** Real integration exercise: runs only in an isolated GitHub-hosted job, never on a developer's machine. */
import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { DOCKER_CLI_ENV, type RuntimeKind } from "../../contract/runtime/index.ts";
import { parseConfig } from "../../deploy/config.ts";
import { MODULES } from "../../deploy/plan.ts";
import { hostForeground } from "../../deploy/platform/foreground.ts";
import { serviceRef } from "../../deploy/platform/host.ts";
import type { ServiceManager, Unit } from "../../deploy/platform/manager.ts";
import { IMAGE as POSTGRES_IMAGE, readEnvFile, SUPERUSER } from "../../deploy/postgres.ts";
import { machineExec } from "./exec.ts";
import type { PortPlan } from "./home.ts";
import { freePort, moduleManifests, planPorts, portConflict, prepareHome, runNamespace } from "./home.ts";
import { resolveRelease } from "./release.ts";
import { exerciseInstall } from "./scenario.ts";
import { installationSnapshot } from "./snapshot.ts";

/** How much of a log a diagnosis shows: enough to see what a service did, not enough to bury the failure. */
export const LOG_TAIL = 80;
/** A command of this job answers within a minute; the steps that build and install get a budget of their own. */
export const COMMAND_TIMEOUT_MS = 60_000;
/** An install clones, builds images and runs each module's own check: the family's budget for that is 45 minutes. */
export const INSTALL_TIMEOUT_MS = 45 * 60 * 1000;
/** `setup --check` and `doctor` run every module's verify and doctor inside, so they are not one-command fast. */
export const PROOF_TIMEOUT_MS = 5 * 60 * 1000;
/** How long a wait retries, on the wall clock; one attempt is bounded by its own command's budget, not by this. */
export const WAIT_MS = 120_000;
const WAIT_PAUSE_MS = 2_000;
/** A runaway service can write a large log; only this much of each one is read. */
const LOG_BYTES = 256 * 1024;

/**
 * The user whose own container daemon a hand run or a self-hosted runner may use: named by `PATROL_E2E_RUNNER_USER`,
 * and `ci` by convention. Nothing of one machine's account, host or runner is written here.
 */
export const RUNNER_USER = (process.env.PATROL_E2E_RUNNER_USER ?? "").trim() || "ci";

/**
 * Where a real installation may run. A GitHub-hosted runner is disposable by definition. A self-hosted one is only
 * disposable as the family's own CI user: on any other user of that machine the container daemon is the one the
 * installation in use runs on, and the container, volume and network names the deploy uses are fixed.
 */
export function permitsRealInstall(
  env: Record<string, string | undefined>,
  user: string = userInfo().username,
): boolean {
  const actions = env.CI === "true" && env.GITHUB_ACTIONS === "true" && Boolean(env.RUNNER_TEMP);
  if (env.RUNNER_ENVIRONMENT === "github-hosted") return actions;
  // Anywhere else — a self-hosted runner, or a hand run — only the family's own CI user, whose container daemon holds
  // nothing of an installation. `PATROL_E2E_RUNNER` is how a hand run says it is that job and not a developer's shell.
  return user === RUNNER_USER && (actions || env.PATROL_E2E_RUNNER === RUNNER_USER);
}
export function isCleanCheck(result: { code: number; out: string }): boolean {
  if (result.code !== 0) return false;
  const lines = result.out.split(/\r?\n/);
  if (lines.some((line) => line.startsWith("BLOCKING "))) return false;
  const optional = lines.filter((line) => line.startsWith("optional "));
  // Either the setup said there is nothing to do, or every item it listed is one this job excuses by name. An output
  // that is neither — a crash, an empty answer — is not a clean check.
  const answered = lines.includes(NOTHING_MISSING) || optional.length > 0;
  return answered && optional.every((line) => excused(line));
}

/** What `deploy/setup.ts` prints when the pending list is empty. */
const NOTHING_MISSING = "nothing is missing";

/**
 * The pending items this job excuses, in the same mould as `ALLOWED_DOCTOR_FAILURES`: what a hosted x86_64 runner
 * cannot have and that no install of this job could change. The sandbox image of OmniPatrol is arm64 only, so its
 * module reports the architecture as something missing, and it is reported as optional.
 */
export const ALLOWED_PENDING: readonly RegExp[] = [/^optional platform:arch:/];

const excused = (line: string): boolean => ALLOWED_PENDING.some((pattern) => pattern.test(line));

/** The pending lines of a `--check` that this job excuses, as the setup printed them, so the job can say so. */
export function excusedPending(output: string): string[] {
  return output.split(/\r?\n/).filter((line) => line.startsWith("optional ") && excused(line));
}

/**
 * What a command that did not pass said, redacted as everything else this job prints. A diagnosis that only shows the
 * machine hides the answer the command itself gave, which is the one that names what is missing.
 */
export function commandReport(label: string, result: Result | null, home: string): string {
  if (result === null) return `$ ${label}\nnever answered`;
  return (
    `$ ${label} (exit ${result.code})\n` +
    `stdout:\n${recentOutput(result.out, home)}\n` +
    `stderr:\n${recentOutput(result.err, home)}`
  );
}
export function successfulDoctorLines(output: string): string[] {
  return output.split(/\r?\n/).filter((line) => /^ok [a-z0-9.-]+$/.test(line));
}

/**
 * What this job cannot have, and says so instead of failing: the sandbox host of OmniPatrol. Its image is arm64 only
 * (`deployment/host-image/Dockerfile` unpacks aarch64 binaries) and its gateway is a service of the machine, so on a
 * hosted x86_64 runner with no real harness that module's own doctor cannot pass. The excuse is one check wide: the
 * module's health, its verify and every other module still have to pass, and `install` and `verify` never touch the
 * image — the sandbox host is built by the module's `setup`, which this job does not run.
 */
export const ALLOWED_DOCTOR_FAILURES: readonly RegExp[] = [/^FAIL omnipatrol\.doctor:/];

export type DoctorOutcome = { ok: string[]; allowed: string[]; failed: string[] };

/** One doctor run read as three lists: what passed, what this job excuses, and what actually failed. */
export function doctorOutcome(output: string, allowed: readonly RegExp[] = ALLOWED_DOCTOR_FAILURES): DoctorOutcome {
  const lines = output.split(/\r?\n/).filter((line) => line.trim() !== "");
  const failures = lines.filter((line) => line.startsWith("FAIL "));
  const excused = (line: string) => allowed.some((pattern) => pattern.test(line));
  return {
    ok: successfulDoctorLines(output),
    allowed: failures.filter(excused),
    failed: failures.filter((line) => !excused(line)),
  };
}

type Result = { code: number; out: string; err: string };
async function child(
  argv: string[],
  home: string,
  input?: string,
  timeoutMs: number = COMMAND_TIMEOUT_MS,
): Promise<Result> {
  const env: Record<string, string> = {
    HOME: home,
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    PATROL_SERVICE_MANAGER: "foreground",
    ...(process.env.XDG_RUNTIME_DIR ? { XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR } : {}),
    ...(process.env.DBUS_SESSION_BUS_ADDRESS ? { DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS } : {}),
  };
  const spawned = Bun.spawn(argv, {
    cwd: home,
    env,
    stdin: input === undefined ? "ignore" : new TextEncoder().encode(input),
    stdout: "pipe",
    stderr: "pipe",
    timeout: timeoutMs,
  });
  const [out, err, code] = await Promise.all([
    new Response(spawned.stdout).text(),
    new Response(spawned.stderr).text(),
    spawned.exited,
  ]);
  // Killed by its own budget: what it printed so far is the only trace of what it was doing, so it goes in the error.
  // Bun's `killed` is true of any child that has finished, so the mark of the budget is a signal and no exit code.
  if (spawned.exitCode === null && spawned.signalCode !== null)
    throw new Error(
      `${argv.join(" ")} did not answer within ${timeoutMs}ms and was killed` +
        `\nstdout:\n${recentOutput(out, home)}\nstderr:\n${recentOutput(err, home)}`,
    );
  return { code, out, err };
}

function recentOutput(output: string, home: string, lines: number = LOG_TAIL): string {
  const config = join(home, ".config/patrol");
  const token = process.env.PATROL_CI_GIT_TOKEN;
  const secrets = [
    process.env.PATROL_CI_APP_KEY,
    token,
    token ? Buffer.from(`x-access-token:${token}`).toString("base64") : undefined,
  ];
  if (existsSync(config)) {
    for (const file of readdirSync(config).filter((name) => name.endsWith("secrets.env"))) {
      for (const value of readEnvFile(join(config, file)).values()) secrets.push(value);
    }
  }
  let safe = output.replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/g, "[redacted]");
  for (const secret of secrets) {
    if (secret && secret.length >= 8) {
      safe = safe.replaceAll(secret, "[redacted]");
      safe = safe.replaceAll(encodeURIComponent(secret), "[redacted]");
      // A log usually quotes the password of a URL rather than the URL: it goes too.
      const password = urlPassword(secret);
      if (password !== null && password.length >= 8) safe = safe.replaceAll(password, "[redacted]");
    }
  }
  return safe.split(/\r?\n/).slice(-lines).join("\n");
}

/** The password of a secret that is a URL, decoded, or null when it carries none. */
function urlPassword(secret: string): string | null {
  try {
    const password = new URL(secret).password;
    return password === "" ? null : decodeURIComponent(password);
  } catch {
    return null;
  }
}

export type Run = (argv: readonly string[]) => Promise<Result>;
type Redact = (text: string) => string;
/** What a failure prints besides its own output. It receives the home of the installation it is about. */
export type Diagnose = (home: string) => Promise<string>;

/** The state directory the installation named, or null when there is no configuration to read it from. */
function stateDirOf(home: string): string | null {
  const path = join(home, ".config/patrol/patrol.yaml");
  if (!existsSync(path)) return null;
  try {
    return parseConfig(readFileSync(path, "utf8"), home).stateDir;
  } catch {
    return null;
  }
}

/**
 * The tail of every unit log under `<state_dir>/logs`, which is where both the foreground manager of this job and the
 * platform units of the base write. A diagnosis that cannot read a log says so instead of failing.
 */
async function unitLogs(home: string, redact: Redact): Promise<string[]> {
  const state = stateDirOf(home);
  const dir = state === null ? null : join(state, "logs");
  if (dir === null || !existsSync(dir)) return [];
  const found: string[] = [];
  for (const name of readdirSync(dir)
    .filter((file) => file.endsWith(".log"))
    .sort()) {
    const path = join(dir, name);
    try {
      const file = Bun.file(path);
      found.push(`# ${path}\n${redact(await file.slice(Math.max(0, file.size - LOG_BYTES)).text())}`);
    } catch (error) {
      found.push(`# ${path}\nunreadable: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return found;
}

/**
 * The verbs that list containers are the engine's own and the runtime port has no listing of its own, so each kind
 * gets its two lines here. A verb an engine does not have is not a broken diagnosis: the command and its answer are
 * printed, and the unit logs below carry the evidence that does not depend on the engine at all.
 */
const LISTING: Record<
  RuntimeKind,
  { all: readonly string[]; names: readonly string[]; logs: (name: string, tail: number) => readonly string[] }
> = {
  docker: {
    all: ["ps", "-a"],
    names: ["ps", "-a", "--format", "{{.Names}}"],
    logs: (name, tail) => ["logs", "--tail", String(tail), name],
  },
  // The Apple engine has no Go templates: its format is one of json, table, yaml or toml, and `--quiet` prints the id,
  // which for its containers is the name.
  apple: {
    all: ["ls", "--all"],
    names: ["ls", "--all", "--quiet"],
    // The Apple engine counts lines with -n, and has no --tail.
    logs: (name, tail) => ["logs", "-n", String(tail), name],
  },
};

/**
 * What an installation of the family leaves in an engine, by name. The deploy and the modules use fixed names and a
 * run that failed takes nothing back with it, so the next run finds the container of the last one — and its mounts
 * point at a home that is already gone. A name of the family is a residue of this job and never part of an
 * installation, because this job only runs where the engine is the CI user's own.
 */
/**
 * What belongs to a run of this job, by name: the family's own prefix, and the namespaces this job gives its runs. A
 * teardown at the start of a run cleans up after a run whose home — and with it the namespace it chose — is gone, so
 * the namespace is recognized by its shape and not by its value.
 */
export const FAMILY_CONTAINER = /^(patrol|omnipatrol|tracepatrol|contextpatrol|e2e[a-z0-9]{1,18})-/;
export const FAMILY_VOLUME = /^(patrol|omnipatrol|tracepatrol|contextpatrol|e2e[a-z0-9]{1,18})_/;
export const RESIDUE_NETWORK = "patrol";
/** The names of the engine's own proof: nothing an installation uses is touched by it. */
export const SELFTEST_NETWORK = "patrol-selftest";
export const SELFTEST_NAMED = "patrol-selftest-named";
export const SELFTEST_DEFAULT = "patrol-selftest-default";
/**
 * The networks a run of this job can leave behind: the installation's, the engine self-test's own, and the one named
 * after a namespace this job chose — which a teardown at the start of the next run cannot know by value.
 */
export function residueNetwork(name: string): boolean {
  return name === RESIDUE_NETWORK || name === SELFTEST_NETWORK || /^e2e[a-z0-9]{1,18}$/.test(name);
}

/**
 * The verbs a teardown needs and the runtime port does not have: listing, and taking a network back. They are the
 * engine's own, so each kind gets its own; one an engine does not have answers with an error, which the teardown says
 * and survives — what it is for is the containers, and those go through names it already knows.
 */
/** The verbs a teardown of each engine uses, per resource. The columns are the engine's own: see `docker` below. */
export const teardownVerbs: Record<
  RuntimeKind,
  {
    containers: readonly string[];
    volumes: readonly string[];
    networks: readonly string[];
    stop: (name: string) => readonly string[];
    remove: (name: string) => readonly string[];
    removeVolume: (name: string) => readonly string[];
    removeNetwork: (name: string) => readonly string[];
  }
> = {
  docker: {
    // Docker's own columns: `ps` prints `.Names`, `volume ls` and `network ls` print `.Name`. One template for the three
    // makes two of the listings fail, and a teardown that cannot list leaves the volume and the network behind.
    containers: ["ps", "-a", "--format", "{{.Names}}"],
    volumes: ["volume", "ls", "--format", "{{.Name}}"],
    networks: ["network", "ls", "--format", "{{.Name}}"],
    stop: (name) => ["stop", name],
    remove: (name) => ["rm", "--force", name],
    removeVolume: (name) => ["volume", "rm", name],
    removeNetwork: (name) => ["network", "rm", name],
  },
  apple: {
    containers: ["ls", "--all", "--quiet"],
    volumes: ["volume", "ls", "--quiet"],
    networks: ["network", "ls", "--quiet"],
    stop: (name) => ["stop", name],
    remove: (name) => ["delete", "--force", name],
    removeVolume: (name) => ["volume", "delete", name],
    removeNetwork: (name) => ["network", "delete", name],
  },
};

const ABSENT = /no such|not found|does not exist/i;

/** The last line an answer carries, which is the one that names the cause. */
const lastLine = (result: Result): string =>
  `${result.err}\n${result.out}`
    .trim()
    .split(/\r?\n/)
    .filter((line) => line.trim() !== "")
    .at(-1) ?? `exit ${result.code}`;

// A process of this job is one whose identity is written down — a unit's pidfile. There is no sweep by command line and
// never a `pgrep`/`pkill` of a name: see the teardown below for why.

export type TeardownOptions = {
  run: Run;
  /**
   * The instance's state directory (`<home>/.patrol`). The units registered there are stopped first, by the manager that
   * proves ownership, and only after they are gone are the containers removed — a keep-alive service that is still alive
   * recreates its container as soon as it is removed.
   */
  state?: string;
  /** How this instance's units are managed. The CI lane runs the deploy's own foreground supervisors. */
  units?: "foreground" | "none";
  /** The manager for those units; a test provides its own, and a real run gets the product's. */
  manager?: ServiceManager;

  kind?: RuntimeKind;
  cli?: string;
  env?: Record<string, string | undefined>;
  user?: string;
  log?: (line: string) => void;
};

const lastLineOf = (answer: { out: string; err: string }): string =>
  `${answer.err} ${answer.out}`.trim().split(/\r?\n/).filter(Boolean).at(-1) ?? "no answer";

/**
 * Takes back what a run of this job leaves behind, in one order: this instance's units, then its containers, its volumes
 * and its network — never a stranger's process, and never a name the engine did not list.
 *
 * The units come first because a supervised service is kept alive: removing its container while its supervisor runs is
 * how a container reappears one second after it was removed. A unit that does not stop is a failure of the cleanup and
 * the containers are not touched: a half-cleaned engine that says so is better than a clean-looking one that is not.
 */
export async function teardown(options: TeardownOptions): Promise<string[]> {
  const user = options.user ?? userInfo().username;
  if (!permitsRealInstall(options.env ?? process.env, user))
    throw new Error(
      `the teardown of an install-e2e run is restricted to the ${RUNNER_USER} user, and this process is ${user}: ` +
        "on any other user these containers, volumes and networks belong to the installation in use",
    );
  const kind = options.kind ?? (process.platform === "darwin" ? "apple" : "docker");
  const configured = process.env[DOCKER_CLI_ENV]?.trim();
  const cli = options.cli ?? (kind === "apple" ? "container" : configured || "docker");
  const verbs = teardownVerbs[kind];
  const say = options.log ?? ((line: string) => console.log(line));
  const run = options.run;
  const removed: string[] = [];
  const problems: string[] = [];

  /** The units of this instance, the ones that start work first: deploy, boot, a runner, a scheduler. */
  const priority = (name: string) => (/deploy|boot|runner|scheduler|alert/.test(name) ? 0 : 1);
  const stopUnits = async (): Promise<void> => {
    if (options.units !== "foreground" || options.state === undefined) return;
    const at = join(options.state, "foreground");
    if (!existsSync(at)) return;
    const manager = options.manager ?? hostForeground(options.state);
    const units = readdirSync(at)
      .filter((name) => name.endsWith(".unit.json"))
      .map((name) => JSON.parse(readFileSync(join(at, name), "utf8")) as Unit)
      .sort((left, right) => priority(left.name) - priority(right.name) || left.name.localeCompare(right.name));
    for (const unit of units) {
      try {
        await manager.stop(unit);
      } catch (error) {
        problems.push(`${unit.name}: ${error instanceof Error ? error.message : String(error)}`);
        continue;
      }
      if (await manager.running(unit)) problems.push(`${unit.name} is still running after its stop`);
      else say(`teardown: stopped the unit ${unit.name}`);
    }
    if (problems.length > 0)
      throw new Error(
        `the teardown did not stop this instance's units, so its containers were not touched: ${problems.join("; ")}`,
      );
  };

  /**
   * What the engine says is there. Only that is taken back: this engine answers the same sentence for a volume that
   * does not exist and for one that is in use, so asking for a name it never listed would print a refusal that means
   * nothing — and what survives a removal that was asked for is a real error, and is still printed.
   */
  const listed = async (verb: readonly string[], family: RegExp | ((name: string) => boolean)) => {
    const answer = await run([cli, ...verb]);
    if (answer.code !== 0) {
      // Silence is not cleanliness: a listing that did not answer is recorded and fails the teardown at the end.
      problems.push(`${cli} ${verb.join(" ")}: ${lastLineOf(answer)}`);
      say(`teardown: the engine did not list ${verb.join(" ")}: ${lastLineOf(answer)}`);
      return [];
    }
    const wanted = family instanceof RegExp ? (name: string) => family.test(name) : family;
    return answer.out
      .split(/\r?\n/)
      .map((name) => name.trim())
      .filter((name) => name !== "" && wanted(name));
  };
  const take = async (what: string, argv: readonly string[]) => {
    const result = await run([cli, ...argv]);
    if (result.code === 0) {
      removed.push(what);
      say(`teardown: removed ${what}`);
      return;
    }
    const answer = `${result.out} ${result.err}`.trim();
    if (ABSENT.test(answer)) return;
    problems.push(`${what} stayed: ${lastLineOf(result)}`);
    say(`teardown: ${what} stayed: ${lastLineOf(result)}`);
  };

  // 1. The units first, and only when they are gone do the containers follow.
  await stopUnits();

  // 2. Containers, volumes and the network — each with the engine's own column.
  for (const name of await listed(verbs.containers, FAMILY_CONTAINER)) {
    await run([cli, ...verbs.stop(name)]);
    await take(`container ${name}`, verbs.remove(name));
  }
  for (const name of await listed(verbs.volumes, FAMILY_VOLUME)) await take(`volume ${name}`, verbs.removeVolume(name));
  // The installation's network, and the self-test's own: a job cancelled mid-proof leaves the second one behind, and a
  // name that is taken would fail the next proof before it starts.
  for (const name of await listed(verbs.networks, (entry) => residueNetwork(entry)))
    await take(`network ${name}`, verbs.removeNetwork(name));

  // 3. What is still there is asked again: a removal that was asked for and did not happen is not a clean engine.
  const left = [
    ...(await listed(verbs.containers, FAMILY_CONTAINER)).map((name) => `container ${name}`),
    ...(await listed(verbs.volumes, FAMILY_VOLUME)).map((name) => `volume ${name}`),
    ...(await listed(verbs.networks, (entry) => residueNetwork(entry))).map((name) => `network ${name}`),
  ];
  for (const what of left) problems.push(`still there after the removal: ${what}`);

  if (problems.length > 0)
    throw new Error(
      `the teardown could not prove the engine is clean: ${problems.join("; ")}` +
        (removed.length > 0 ? ` (removed: ${removed.join(", ")})` : ""),
    );
  return removed;
}

/** The container that keeps the default network of the CI user's Apple engine active for the whole job. */
export const NETWORK_ANCHOR = "patrol-ci-anchor";

/**
 * On the Apple engine the first network of a user that has a container takes the host bridge; the default network, when it
 * comes up after a named one, takes that bridge over and the named network loses its route to the host: a PostgreSQL that is
 * up and healthy then answers nothing on its published port nor at its own address. The default network is therefore brought
 * up first, by a container that does nothing and stays until the teardown of the job; the installation's own network then
 * gets a bridge of its own, and the default network can be used and emptied by anything after it (the tests of the release
 * start and remove a disposable PostgreSQL on it). The Docker engine has no such bridge: nothing is started there.
 */
export async function holdDefaultNetwork(options: {
  run: Run;
  kind?: RuntimeKind;
  cli?: string;
  env?: NodeJS.ProcessEnv;
  user?: string;
  log?: (line: string) => void;
}): Promise<boolean> {
  const user = options.user ?? userInfo().username;
  if (!permitsRealInstall(options.env ?? process.env, user))
    throw new Error(`the default network is held only for the ${RUNNER_USER} user, and this process is ${user}`);
  const kind = options.kind ?? (process.platform === "darwin" ? "apple" : "docker");
  if (kind !== "apple") return false;
  const cli = options.cli ?? "container";
  const say = options.log ?? ((line: string) => console.log(line));
  const started = await options.run([
    cli,
    "run",
    "--detach",
    "--name",
    NETWORK_ANCHOR,
    "docker.io/library/postgres:17",
    "sleep",
    "infinity",
  ]);
  if (started.code !== 0) {
    say(`anchor: the default network could not be held: ${(started.err || started.out).trim().split(/\r?\n/).at(-1)}`);
    return false;
  }
  say(`anchor: ${NETWORK_ANCHOR} holds the default network`);
  return true;
}

/** The databases of a PostgreSQL container, and the tables of each: names and numbers, never a row. */
const DATABASES = "select datname from pg_database where not datistemplate order by 1";
const TABLES = "select schemaname || '.' || relname || ' ' || n_live_tup from pg_stat_user_tables order by 1";

/**
 * What is inside one PostgreSQL container of the installation: every database, and the tables of each with the count
 * its statistics hold — and, for a table that looks like spans, the exact count too, because whether a span reached the
 * table or the read is at fault is the question a doctor's failure leaves open and the containers' logs never answer.
 *
 * The superuser's own socket is what `initdb` leaves in `trust`: no password and no URL ever enters here. Names and
 * numbers only — no row of any table is read — and the whole answer goes through the same redaction as everything else.
 */
export async function databaseReport(run: Run, redact: Redact, cli: string, container: string): Promise<string> {
  const psql = (database: string | null, sql: string) =>
    run([
      cli,
      "exec",
      container,
      "psql",
      "-U",
      SUPERUSER,
      ...(database === null ? [] : ["-d", database]),
      "-At",
      "-c",
      sql,
    ]);
  const rows = (text: string) =>
    text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== "");
  const last = (result: Result) =>
    `${result.err}\n${result.out}`
      .trim()
      .split(/\r?\n/)
      .filter((line) => line.trim() !== "")
      .at(-1) ?? `exit ${result.code}`;

  const databases = await psql(null, DATABASES);
  if (databases.code !== 0) return redact(`# ${container}: psql did not answer: ${last(databases)}`);
  const sections: string[] = [];
  for (const database of rows(databases.out)) {
    const tables = await psql(database, TABLES);
    let body: string;
    if (tables.code !== 0) body = `psql did not answer: ${last(tables)}`;
    else {
      const lines: string[] = [];
      for (const line of rows(tables.out)) {
        const found = /^([^.\s]+)\.(\S+) (\d+)$/.exec(line);
        const schema = found?.[1];
        const name = found?.[2];
        const estimate = found?.[3];
        if (!schema || !name || !estimate) {
          lines.push(line);
          continue;
        }
        let counted = "";
        if (/span/i.test(name)) {
          // The estimate is what the statistics hold; a table of spans is asked for its exact count, and only that.
          const exact = await psql(database, `select count(*) from "${schema}"."${name}"`);
          if (exact.code === 0) counted = ` (counted ${exact.out.trim()})`;
        }
        lines.push(`${schema}.${name} ${estimate}${counted}`);
      }
      body = lines.length === 0 ? "no table of its own" : lines.join("\n");
    }
    sections.push(redact(`# ${container}, ${database}\n${body}`));
  }
  return sections.join("\n\n");
}

/**
 * What the runner shows when a step fails: the containers of the installation as the engine sees them, the tail of each
 * of their logs, and the tail of each unit log. The runner of this job is dedicated, so every container it has is the
 * installation's. Everything goes through the same redaction as the output of the failed step.
 */
export async function failureDiagnostics(
  home: string,
  run: Run = (argv) => child([...argv], home),
  redact: Redact = (text) => recentOutput(text, home),
  options: { cli?: string; kind?: RuntimeKind; tail?: number } = {},
): Promise<string> {
  const kind = options.kind ?? (process.platform === "darwin" ? "apple" : "docker");
  const configured = process.env[DOCKER_CLI_ENV]?.trim();
  const cli =
    options.cli ?? (kind === "apple" || !configured ? (kind === "apple" ? "container" : "docker") : configured);
  const listing = LISTING[kind];
  const tail = options.tail ?? LOG_TAIL;
  const sections: string[] = [];
  /** An engine that is not there is an answer, not a broken diagnosis. */
  const quietly: Run = async (argv) =>
    run([...argv]).catch((error: unknown) => ({
      code: 1,
      out: "",
      err: error instanceof Error ? error.message : String(error),
    }));
  const section = async (argv: readonly string[]): Promise<string> => {
    const result = await quietly(argv);
    const body = result.out.trim() || result.err.trim() || `no output (exit ${result.code})`;
    sections.push(`$ ${argv.join(" ")}\n${redact(body)}`);
    return result.out;
  };
  // The names are asked for quietly: the listing that follows already shows them, with their state.
  const names = (await quietly([cli, ...listing.names])).out
    .split(/\r?\n/)
    .map((name) => name.trim())
    .filter((name) => name !== "");
  const listed = await section([cli, ...listing.all]);
  for (const name of names) await section([cli, ...listing.logs(name, tail)]);
  // After the logs, what the databases hold: whether a span reached its table is the one thing the logs cannot say.
  for (const name of names.filter((entry) => entry.endsWith("-postgres")))
    sections.push(await databaseReport(quietly, redact, cli, name));
  // What a published port is worth from the host: a container that is running and a port nobody accepts on are two failures.
  sections.push(await portProbes(home));
  // The same handshake straight to the address of each container, past the host's forwarder: if the address answers and the
  // published port does not, the fault is the forwarder and not the database.
  sections.push(await addressProbes(listed));
  await section(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]);
  await section(["arp", "-an"]);
  await section(["netstat", "-rn", "-f", "inet"]);
  await section([cli, "network", "ls"]);
  return [...sections, ...(await unitLogs(home, redact))].join("\n\n");
}

/** One TCP connect to 127.0.0.1:<port>, answered in a word. */
export async function reaches(port: number, wait = 2000): Promise<string> {
  try {
    const socket = await Promise.race([
      Bun.connect({ hostname: "127.0.0.1", port, socket: { data() {}, error() {} } }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timed out")), wait)),
    ]);
    socket.end();
    return "accepts connections";
  } catch (error) {
    return error instanceof Error ? error.message.replace(/\s+/g, " ").slice(0, 80) : "refused";
  }
}

/**
 * Whether something that speaks PostgreSQL answers on 127.0.0.1:<port>: the protocol's own SSLRequest (eight bytes, no
 * credential) is answered with one letter by a server, and by nothing by a forwarder whose far end is not there. A port that
 * accepts a connection proves the forwarder, not the database behind it.
 */
export async function speaksPostgres(port: number, wait = 3000, host = "127.0.0.1"): Promise<string> {
  const request = new Uint8Array([0, 0, 0, 8, 4, 210, 22, 47]);
  return await new Promise<string>((resolve) => {
    let settled = false;
    const done = (said: string, socket?: { end(): void }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.end();
      } catch {}
      resolve(said);
    };
    const timer = setTimeout(() => done("no answer to the PostgreSQL handshake (timed out)"), wait);
    Bun.connect({
      hostname: host,
      port,
      socket: {
        open(socket) {
          socket.write(request);
        },
        data(socket, bytes) {
          const letter = String.fromCharCode(bytes[0] ?? 0);
          done(
            letter === "S" || letter === "N"
              ? `answers the PostgreSQL handshake (${letter})`
              : "answers, but not as PostgreSQL",
            socket,
          );
        },
        close() {
          done("connection closed with no answer: nothing speaks PostgreSQL behind this port");
        },
        error() {
          done("connection failed");
        },
      },
    }).catch(() => done("connection failed"));
  });
}

/** The container addresses of an engine's listing, tried with the PostgreSQL handshake on its own port. Addresses and words only. */
export async function addressProbes(listing: string): Promise<string> {
  const lines: string[] = [];
  for (const line of listing.split(/\r?\n/)) {
    const found = /^(\S*postgres\S*)\s.*?\s(\d{1,3}(?:\.\d{1,3}){3})\/\d+/.exec(line);
    if (found?.[1] && found[2])
      lines.push(`${found[1]} ${found[2]}:5432: ${await speaksPostgres(5432, 3000, found[2])}`);
  }
  return `containers, straight to their addresses:\n${lines.join("\n") || "none with an address"}`;
}

/** The ports this installation's own `patrol.yaml` names, each tried from the host. Only numbers and words, no secret. */
export async function portProbes(home: string): Promise<string> {
  try {
    const config = Bun.YAML.parse(readFileSync(join(home, ".config/patrol/patrol.yaml"), "utf8")) as {
      postgres?: { port?: unknown };
      shell?: { port?: unknown };
    };
    const lines: string[] = [];
    for (const [name, port] of [
      ["postgres", config.postgres?.port],
      ["shell", config.shell?.port],
    ] as const)
      if (typeof port === "number" && Number.isInteger(port))
        lines.push(
          `${name} 127.0.0.1:${port}: ${await reaches(port)}${name === "postgres" ? `; ${await speaksPostgres(port)}` : ""}`,
        );
    return `ports of patrol.yaml, from the host:\n${lines.join("\n") || "none named"}`;
  } catch {
    return "ports of patrol.yaml, from the host:\nthe file could not be read";
  }
}

export type MustOptions = { input?: string; diagnose?: Diagnose; timeoutMs?: number };

export async function must(argv: string[], home: string, step: string, options: MustOptions = {}): Promise<Result> {
  const diagnose = options.diagnose ?? failureDiagnostics;
  let result: Result;
  try {
    result = await child(argv, home, options.input, options.timeoutMs);
  } catch (error) {
    // A command killed by its own budget already says what it printed; the step's name says where it happened.
    throw new Error(`${step}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (result.code !== 0) {
    // A diagnosis explains a failure and never replaces it: one that breaks is dropped, not reported.
    const found = await diagnose(home).catch(() => "");
    throw new Error(
      `${step} failed (exit ${result.code})\nstdout:\n${recentOutput(result.out, home)}\nstderr:\n${recentOutput(result.err, home)}` +
        (found === "" ? "" : `\ndiagnosis:\n${found}`),
    );
  }
  console.log(`ok ${step}`);
  return result;
}

export type WaitOptions = { budgetMs?: number; pauseMs?: number };

/**
 * A check may race a service coming up, so it is asked again — for a wall clock, not for a count of attempts: a slow
 * attempt must not be multiplied into an hour. Success still requires the real command to pass.
 */
export async function waitFor(
  check: () => Promise<boolean>,
  name: string,
  diagnose?: () => Promise<string>,
  options: WaitOptions = {},
): Promise<void> {
  const budgetMs = options.budgetMs ?? WAIT_MS;
  const pauseMs = options.pauseMs ?? WAIT_PAUSE_MS;
  const started = Date.now();
  let attempts = 0;
  for (;;) {
    attempts += 1;
    if (await check()) return;
    if (Date.now() - started >= budgetMs) break;
    await Bun.sleep(pauseMs);
  }
  const spent = Math.round((Date.now() - started) / 1000);
  const found = diagnose === undefined ? "" : await diagnose().catch(() => "");
  throw new Error(
    `${name} did not pass within ${Math.round(budgetMs / 1000)}s of waiting: ${attempts} attempt(s) in ${spent}s` +
      (found === "" ? "" : `\ndiagnosis:\n${found}`),
  );
}

export async function liveInstall(root: string, modules: string[]): Promise<void> {
  if (!permitsRealInstall(process.env)) throw new Error("Real install is restricted to GitHub Actions");
  if (modules.some((id) => id === "patrol" || !MODULES.includes(id))) throw new Error("Unknown module in CI matrix");
  const appId = process.env.PATROL_CI_APP_ID ?? "";
  const installationId = process.env.PATROL_CI_INSTALLATION_ID ?? "";
  const privateKey = process.env.PATROL_CI_APP_KEY ?? "";
  const token = process.env.PATROL_CI_GIT_TOKEN ?? "";
  const patrol = process.env.PATROL_CI_PATROL_SHA ?? "";
  if (!token || !patrol) throw new Error("CI App token or Patrol revision is missing");
  const env = { HOME: process.env.HOME ?? "", PATH: process.env.PATH ?? "/usr/bin:/bin" };
  /** The engine of this user, for what the runtime port has no verb for: a listing, a network, the process table. */
  const engineRun: Run = (argv) => machineExec({ ...env, USER: userInfo().username, LC_ALL: "en_US.UTF-8" })([...argv]);
  // Every runner of the family is the same user, and the names an installation uses are fixed: one job at a time.
  const lock = await acquireEngineLock({
    dir: join(homedir(), ENGINE_LOCK),
    owner: { run: process.env.GITHUB_RUN_ID ?? randomBytes(8).toString("hex"), pid: process.pid },
  });
  const signal = (why: NodeJS.Signals) => {
    lock.release();
    console.error(`install-e2e: ${why}, the engine lock is released`);
    process.exit(1);
  };
  process.once("SIGTERM", () => signal("SIGTERM"));
  process.once("SIGINT", () => signal("SIGINT"));
  try {
    // A run that failed took nothing back, and what it left would be mounted into the home of this one: the engine is
    // cleared before anything is installed, and cleared again whatever happens to this run.
    console.log("teardown: taking back what a previous run left");
    await teardown({ run: engineRun }).catch((error: unknown) =>
      console.error(`teardown: ${error instanceof Error ? error.message : String(error)}`),
    );
    await holdDefaultNetwork({ run: engineRun }).catch((error: unknown) =>
      console.error(`anchor: ${error instanceof Error ? error.message : String(error)}`),
    );
    // Before an hour of installing: a route the host lost to a network is a failure of the machine, not of a module.
    await engineSelfTest({ run: engineRun });
    await install(root, modules, engineRun, { appId, installationId, privateKey, token, patrol });
  } finally {
    lock.release();
  }
}

async function install(
  root: string,
  modules: string[],
  engineRun: Run,
  credentials: {
    appId: string;
    installationId: string;
    privateKey: string;
    token: string;
    patrol: string;
  },
): Promise<void> {
  const { appId, installationId, privateKey, token, patrol } = credentials;
  const env = { HOME: process.env.HOME ?? "", PATH: process.env.PATH ?? "/usr/bin:/bin" };
  const resolved = await resolveRelease({
    root,
    exec: machineExec(env),
    patrol,
    token,
    overrides: {
      omnipatrol: process.env.PATROL_CI_OMNIPATROL_SHA ?? "",
      tracepatrol: process.env.PATROL_CI_TRACEPATROL_SHA ?? "",
      contextpatrol: process.env.PATROL_CI_CONTEXTPATROL_SHA ?? "",
    },
    log: (line) => console.log(line),
  });
  // The loopback belongs to the machine, not to the user, and a module's port comes from its own manifest — which is
  // fixed, and is the port an installation in use already holds. So every port of this run is chosen free instead,
  // from what each module declares at the revision just resolved, and the run gets a namespace of its own to go with
  // them: with a namespace the deploy insists on chosen ports and names everything after it.
  const work = mkdtempSync(join(tmpdir(), "patrol-e2e-manifests-"));
  let plan: PortPlan;
  try {
    const revisions: Record<string, string> = {};
    for (const id of modules) revisions[id] = resolved[id] ?? "";
    const manifests = await moduleManifests({ exec: machineExec(env), root, revisions, token, work });
    plan = planPorts(manifests, runNamespace());
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  // A port the kernel handed out was free when it was handed out, and this machine is not this job's alone.
  const conflict = await portConflict(plan);
  if (conflict !== null) throw new Error(`the loopback of this machine is busy: ${conflict}`);
  const shellPort = plan.shell;
  const home = mkdtempSync(join(process.env.RUNNER_TEMP ?? tmpdir(), "patrol-install-e2e-"));
  try {
    prepareHome(home, modules, { appId, installationId, privateKey }, plan);
    const repo = join(home, "repository");
    mkdirSync(repo, { recursive: true, mode: 0o700 });
    await must(["git", "init", "--quiet", "--initial-branch=main", repo], home, "initialize local repository");
    writeFileSync(join(repo, "README.md"), "# CI fixture\n");
    await must(["git", "-C", repo, "add", "README.md"], home, "stage local fixture");
    await must(
      [
        "git",
        "-C",
        repo,
        "-c",
        "user.name=CI",
        "-c",
        "user.email=ci@example.com",
        "commit",
        "--quiet",
        "-m",
        "fixture",
      ],
      home,
      "commit local fixture",
    );
    const mirrors = join(home, ".patrol/mirrors");
    mkdirSync(mirrors, { recursive: true, mode: 0o700 });
    await must(
      ["git", "clone", "--quiet", "--mirror", repo, join(mirrors, "patrol-ci__example.git")],
      home,
      "seed local mirror",
    );
    const deploy = join(root, "deploy/deploy.sh");
    const call = (args: string[], step: string) =>
      must([deploy, ...args], home, step, { diagnose, timeoutMs: INSTALL_TIMEOUT_MS });
    /** What every failure of this installation prints with it: the containers, their logs and the unit logs. */
    const diagnose = () => failureDiagnostics(home);
    await exerciseInstall(modules, {
      async install(ids) {
        await call(["install", ...ids], `install ${ids.join(",") || "base"}`);
      },
      async firstUser() {
        await waitFor(
          async () => {
            try {
              return (await fetch(`http://127.0.0.1:${shellPort}/health/live`, { signal: AbortSignal.timeout(2000) }))
                .ok;
            } catch {
              return false;
            }
          },
          "shell health",
          diagnose,
        );
        await must(
          ["bun", join(home, ".patrol/current/patrol/apps/shell/src/cli.ts"), "user", "add", "ci-operator", "operator"],
          home,
          "create shell user",
          { input: `${randomBytes(24).toString("hex")}\n` },
        );
      },
      async check() {
        // The last answer of the check is part of its own diagnosis: it is what says what the installation misses.
        // A holder, because a `let` assigned inside a callback is still `null` as far as the compiler can see.
        const last: { result: Result | null } = { result: null };
        await waitFor(
          async () => {
            last.result = await child([deploy, "setup", "--check"], home, undefined, PROOF_TIMEOUT_MS);
            return isCleanCheck(last.result);
          },
          "setup --check",
          async () => `${commandReport("deploy.sh setup --check", last.result, home)}\n\n${await diagnose()}`,
        );
        const allowed = excusedPending(last.result?.out ?? "");
        if (allowed.length === 0) console.log("ok setup --check: nothing is missing");
        for (const line of allowed) console.log(`ok setup --check, ALLOWED ${line}`);
      },
      async doctor() {
        let found: DoctorOutcome = { ok: [], allowed: [], failed: [] };
        await waitFor(
          async () => {
            const result = await child([deploy, "doctor"], home, undefined, PROOF_TIMEOUT_MS);
            found = doctorOutcome(result.out);
            // A run that answers nothing has not happened yet; a check this job excuses is not a failure of its own.
            return found.failed.length === 0 && found.ok.length > 0;
          },
          "doctor",
          diagnose,
        );
        for (const line of found.ok) console.log(line);
        for (const line of found.allowed)
          console.log(`ALLOWED ${line}: this job installs no sandbox host, and its image is arm64 only`);
      },
      snapshot() {
        return installationSnapshot(home);
      },
      token() {
        return (
          readEnvFile(join(home, ".config/patrol/omnipatrol-secrets.env")).get("PATROL_OMNIPATROL_TRACEPATROL_TOKEN") ??
          ""
        );
      },
      async rotate(id) {
        await call(["rotate", id], `rotate ${id}`);
      },
      async remove(id) {
        await call(["remove", id], `remove ${id}`);
      },
    });
  } catch (error) {
    // Printed before anything is taken apart: the containers and the logs a diagnosis names are still there, and a
    // teardown of hundreds of lines must not push the reason for the failure out of the log.
    console.error(error instanceof Error ? error.message : "install failed");
    throw new Reported();
  } finally {
    await takeBack(home, engineRun);
  }
}

/** An error whose message is already on the log: whoever catches it must not print it a second time. */
export class Reported extends Error {
  constructor() {
    super("reported");
    this.name = "Reported";
  }
}

/**
 * Everything one run leaves behind, taken back in the order it has to be: the units of this home, then what the engine
 * still holds, then the home itself. Run whether the install passed or not, and never the reason it fails.
 */
async function takeBack(home: string, run: Run): Promise<void> {
  const dir = join(home, ".patrol/foreground");
  if (existsSync(dir)) {
    const manager = hostForeground(join(home, ".patrol"));
    for (const file of readdirSync(dir).filter((name) => name.endsWith(".unit.json"))) {
      const name = file.slice(0, -".unit.json".length);
      await manager.remove(serviceRef(name)).catch(() => {
        console.error(`Failed to remove foreground service ${name}`);
        process.exitCode = 1;
      });
    }
  }
  await teardown({ run }).catch((error: unknown) =>
    console.error(`teardown: ${error instanceof Error ? error.message : String(error)}`),
  );
  rmSync(home, { recursive: true, force: true });
}

/** The name of the lock that keeps two runs of this job out of one engine, in the home they share. */
export const ENGINE_LOCK = ".patrol-e2e.lock";
/** A holder older than this is a run that died without releasing; the install budget is the measure. */
export const LOCK_STALE_MS = 45 * 60_000;
/**
 * How old a lock directory with no record has to be before it is taken over. Between `mkdir` and the record there is a
 * window in which another job sees a directory and no owner: taking it in that window lets two jobs into one engine,
 * so a record-less lock is somebody else's until it is plainly abandoned.
 */
export const LOCK_ORPHAN_MS = 10_000;
/** How long a run waits for a holder that is alive and recent: longer than an install, shorter than a job. */
export const LOCK_WAIT_MS = 60 * 60_000;
const LOCK_PAUSE_MS = 5_000;

export type LockOwner = { run: string; pid: number };
export type EngineLock = { dir: string; owner: LockOwner; release(): void };

export type LockOptions = {
  dir: string;
  owner: LockOwner;
  staleMs?: number;
  orphanMs?: number;
  waitMs?: number;
  pauseMs?: number;
  now?: () => number;
  alive?: (pid: number) => boolean;
  env?: Record<string, string | undefined>;
  user?: string;
  log?: (line: string) => void;
};

/** A process that is there: signal 0 answers for it, and `EPERM` means it exists and belongs to somebody else. */
export function processAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid < 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** How long a directory has been there, or null when it is gone: for a lock with no record, its age is all there is. */
function ageMs(dir: string, now: () => number): number | null {
  try {
    return now() - statSync(dir).mtimeMs;
  } catch {
    return null;
  }
}

function readOwner(file: string): (LockOwner & { at: number }) | null {
  try {
    const found = JSON.parse(readFileSync(file, "utf8")) as { run?: unknown; pid?: unknown; at?: unknown };
    if (typeof found.run !== "string" || typeof found.pid !== "number" || typeof found.at !== "number") return null;
    return { run: found.run, pid: found.pid, at: found.at };
  } catch {
    return null;
  }
}

/**
 * The engine and its fixed names are one per user, and every runner of the family is the same user: without a lock,
 * the first teardown of one job removes the containers another job is installing. A directory is the lock — making it
 * is atomic — and a holder that is dead or older than an install is taken over, so a job that was cancelled cannot
 * hold the engine forever.
 */
export async function acquireEngineLock(options: LockOptions): Promise<EngineLock> {
  const user = options.user ?? userInfo().username;
  if (!permitsRealInstall(options.env ?? process.env, user))
    throw new Error(`the engine lock is taken only for the ${RUNNER_USER} user, and this process is ${user}`);
  const staleMs = options.staleMs ?? LOCK_STALE_MS;
  const orphanMs = options.orphanMs ?? LOCK_ORPHAN_MS;
  const waitMs = options.waitMs ?? LOCK_WAIT_MS;
  const pauseMs = options.pauseMs ?? LOCK_PAUSE_MS;
  const now = options.now ?? (() => Date.now());
  const alive = options.alive ?? processAlive;
  const say = options.log ?? ((line: string) => console.log(line));
  const file = join(options.dir, "owner.json");
  let waited = 0;
  for (;;) {
    try {
      mkdirSync(options.dir);
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
    const holder = readOwner(file);
    const age = ageMs(options.dir, now);
    const abandoned =
      holder === null ? age !== null && age >= orphanMs : !alive(holder.pid) || now() - holder.at >= staleMs;
    if (abandoned) {
      const who =
        holder === null
          ? `a holder with no record, ${age === null ? "of an unknown age" : `${Math.round(age / 1000)}s old`}`
          : `run ${holder.run} (pid ${holder.pid}), ` +
            (!alive(holder.pid)
              ? "which is not running"
              : `which held it for ${Math.round((now() - holder.at) / 1000)}s`);
      say(`engine lock: taking over from ${who}`);
      rmSync(options.dir, { recursive: true, force: true });
      continue;
    }
    const held =
      holder === null
        ? "a holder that has not written its record yet"
        : `run ${holder.run} (pid ${holder.pid}) for ${Math.round((now() - holder.at) / 1000)}s`;
    if (waited >= waitMs)
      throw new Error(`the engine is in use: ${held}, and this job waited ${Math.round(waitMs / 1000)}s`);
    say(`engine lock: waiting for ${held}`);
    await Bun.sleep(pauseMs);
    waited += pauseMs;
  }
  const owner = { ...options.owner, at: now() };
  writeFileSync(file, `${JSON.stringify(owner)}\n`, { mode: 0o600 });
  say(`engine lock: held by run ${owner.run} (pid ${owner.pid})`);
  let released = false;
  return {
    dir: options.dir,
    owner: options.owner,
    release() {
      if (released) return;
      released = true;
      // Only what this run wrote: a lock that was taken over from it belongs to whoever took it.
      const found = readOwner(file);
      if (found?.run === owner.run && found?.pid === owner.pid) rmSync(options.dir, { recursive: true, force: true });
    },
  };
}

/** What `speaksPostgres` says when something that speaks PostgreSQL is at the other end. */
const HANDSHAKE = /answers the PostgreSQL handshake/;

export type SelfTestOptions = {
  run: Run;
  kind?: RuntimeKind;
  cli?: string;
  env?: Record<string, string | undefined>;
  user?: string;
  log?: (line: string) => void;
  home?: string;
  port?: () => number;
  probe?: (port: number) => Promise<string>;
  attempts?: number;
  pauseMs?: number;
};

/** Ready twice in a row: a fresh volume is initialized behind a temporary server that answers once and is gone. */
async function readyTwice(
  run: Run,
  cli: string,
  name: string,
  attempts: number,
  pauseMs: number,
  sleep: (ms: number) => Promise<void> = (ms) => Bun.sleep(ms),
): Promise<void> {
  let streak = 0;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const result = await run([
      cli,
      "exec",
      name,
      "pg_isready",
      "--host",
      "127.0.0.1",
      "--username",
      "postgres",
      "--quiet",
    ]);
    streak = result.code === 0 ? streak + 1 : 0;
    if (streak >= 2) return;
    await sleep(pauseMs);
  }
  throw new Error(`${name} did not become ready`);
}

/**
 * The proof that the host can still reach a container of each network, before anything is installed. The Apple engine
 * gives its host bridge to the first network of a user that has a container, and a default network brought up after a
 * named one takes that bridge over: the named network then keeps a PostgreSQL that is up, healthy, and unreachable
 * from the host — which is what made `install base` fail on a healthy container. `holdDefaultNetwork` brings the
 * default network up first to prevent it; this says whether that worked, and which network lost its route when it did
 * not. An engine with no such bridge is not asked.
 */
export async function engineSelfTest(options: SelfTestOptions): Promise<void> {
  const user = options.user ?? userInfo().username;
  if (!permitsRealInstall(options.env ?? process.env, user))
    throw new Error(`the engine self-test runs only for the ${RUNNER_USER} user, and this process is ${user}`);
  const kind = options.kind ?? (process.platform === "darwin" ? "apple" : "docker");
  if (kind !== "apple") return;
  const cli = options.cli ?? "container";
  const say = options.log ?? ((line: string) => console.log(line));
  const run = options.run;
  const probe = options.probe ?? ((port: number) => speaksPostgres(port));
  const nextPort = options.port ?? (() => freePort());
  const attempts = options.attempts ?? 120;
  const pauseMs = options.pauseMs ?? 1000;
  // The environment goes in a file, as everywhere else in the family: an argument is a line of a log.
  const envFile = join(tmpdir(), `patrol-selftest-${randomBytes(4).toString("hex")}.env`);
  const boxes = [
    { name: SELFTEST_NAMED, network: SELFTEST_NETWORK as string | null, port: nextPort() },
    { name: SELFTEST_DEFAULT, network: null, port: nextPort() },
  ];
  /** The proof's own things, taken back: before it starts, because a cancelled job leaves them, and after it ends. */
  const takeBack = async () => {
    for (const box of boxes) {
      await run([cli, "stop", box.name]);
      await run([cli, "delete", "--force", box.name]);
    }
    await run([cli, "network", "delete", SELFTEST_NETWORK]);
  };
  writeFileSync(envFile, "POSTGRES_HOST_AUTH_METHOD=trust\n", { mode: 0o600 });
  try {
    await takeBack();
    const created = await run([cli, "network", "create", SELFTEST_NETWORK]);
    if (created.code !== 0) throw new Error(`the network ${SELFTEST_NETWORK} was not created: ${lastLine(created)}`);
    for (const box of boxes) {
      const argv = [cli, "run", "--detach", "--name", box.name];
      if (box.network !== null) argv.push("--network", box.network);
      argv.push("--env-file", envFile, "--publish", `127.0.0.1:${box.port}:5432`, POSTGRES_IMAGE);
      const started = await run(argv);
      if (started.code !== 0) throw new Error(`${box.name} did not start: ${lastLine(started)}`);
    }
    for (const box of boxes) {
      const where = `${box.name} on the ${box.network ?? "default"} network, 127.0.0.1:${box.port}`;
      await readyTwice(run, cli, box.name, attempts, pauseMs);
      const answer = await probe(box.port);
      if (!HANDSHAKE.test(answer)) {
        // Both probes, and the engine's own view: which side lost the route is the whole question.
        say(`self-test: ${where} ${answer}; the port ${await reaches(box.port)}`);
        say(`self-test: ${await portProbes(options.home ?? "")}`);
        say(`self-test: ${await addressProbes((await run([cli, "ls", "--all"])).out)}`);
        throw new Error(`the host lost its route to the network ${box.network ?? "default"}: ${where} ${answer}`);
      }
      say(`self-test: ${where} answers PostgreSQL`);
    }
  } finally {
    await takeBack();
    rmSync(envFile, { force: true });
  }
}

if (import.meta.main) {
  const modules = (process.env.PATROL_CI_MODULES ?? "").split(",").filter(Boolean);
  await liveInstall(join(import.meta.dir, "../.."), modules).catch((error: unknown) => {
    if (!(error instanceof Reported)) console.error(error instanceof Error ? error.message : "install failed");
    process.exitCode = 1;
  });
}
