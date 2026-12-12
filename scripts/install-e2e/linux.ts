#!/usr/bin/env bun
/**
 * The public installation on a hosted Ubuntu runner, with Docker: the repositories are public, so every read is
 * anonymous and the job needs no secret of the repository — a pull request from a fork runs exactly this.
 *
 * One case per job. The base is installed from the checkout under test (`PATROL_INSTALL_REMOTE_PATROL`) and the modules
 * from the public `main` of their own repositories; a release validation installs the pins of `modules.json` and reads
 * nothing local at all. What it proves: the setup checks clean, the doctor answers, a second install changes nothing,
 * the modules come out again, and the engine is empty when the job is over.
 */
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { parsePatrolConfig } from "../../contract/config/config.ts";
import { redactText } from "../../contract/redact/redact.ts";
import { DOCKER_CLI_ENV, installationNames, type RuntimeKind } from "../../contract/runtime/index.ts";
import { scrubSecret } from "../../deploy/databases.ts";
import { MODULES } from "../../deploy/plan.ts";
import { BACKUPS_IN_CONTAINER } from "../../deploy/postgres.ts";
import { lockedSha } from "../../deploy/release.ts";
import { machineExec } from "./exec.ts";
import { moduleManifests, moduleSettings, planPorts, portConflict, prepareHome, runNamespace } from "./home.ts";
import {
  doctorOutcome,
  excusedPending,
  FAMILY_CONTAINER,
  FAMILY_VOLUME,
  isCleanCheck,
  permitsRealInstall,
  residueNetwork,
  teardown,
} from "./live.ts";

/** One case of the install matrix: its name, and the modules the base is installed with. */
export type LinuxCase = { name: string; modules: string[] };

const CASES: Record<string, string[]> = {
  base: [],
  omnipatrol: ["omnipatrol"],
  tracepatrol: ["tracepatrol"],
  contextpatrol: ["contextpatrol"],
  all: ["omnipatrol", "tracepatrol", "contextpatrol"],
};

/** The case a job was asked for, and its modules: the workflow's matrix, or the case's own when it names none. */
export function linuxCase(name: string, modules: string): LinuxCase {
  const known = CASES[name];
  if (known === undefined) throw new Error(`'${name}' is not a case of this workflow`);
  if (modules.trim() === "") return { name, modules: known };
  const asked = modules
    .split(",")
    .map((id) => id.trim())
    .filter((id) => id !== "");
  const unknown = asked.filter((id) => !MODULES.includes(id) || id === "patrol");
  if (unknown.length > 0) throw new Error(`'${unknown[0]}' is not a module of this installation`);
  if (asked.join(",") !== known.join(","))
    throw new Error(
      `case ${name} installs ${known.join(",") || "the base alone"}, and the matrix asked for ${asked.join(",")}`,
    );
  return { name, modules: asked };
}

/** The revision whose manifest plans the ports of a module: the published pin of a release, and `main` elsewhere. */
export function revisionsOf(modules: readonly string[], release: boolean, registry: unknown): Record<string, string> {
  const found: Record<string, string> = {};
  for (const id of modules) {
    if (!release) {
      found[id] = "main";
      continue;
    }
    const sha = lockedSha(registry, id, false);
    if (sha === null) throw new Error(`${id} has no published pin`);
    found[id] = sha;
  }
  return found;
}

/**
 * What this machine cannot do for a module, before anything is installed. The sandbox image of OmniPatrol is built
 * locally from arm64-only binaries, so a machine of another architecture reports it as a pending item instead of
 * building it; on arm64 the build needs the OpenShell CLI (`openshell-gateway`), which no deploy installs — the
 * operator does. Reported as a blocker, never worked around with a fake.
 */
export function sandboxBlocker(
  modules: readonly string[],
  arch: string,
  tools: { openshellGateway: boolean },
): string | null {
  if (!modules.includes("omnipatrol") || arch !== "arm64") return null;
  if (tools.openshellGateway) return null;
  return "the OmniPatrol sandbox image is built on the runner and needs the OpenShell CLI (openshell-gateway) of the pinned version: install it before this case, or leave omnipatrol out of a release on this architecture";
}

/** The pin the base installs at: its own, and never a second resolution of it. */
export function basePin(registry: unknown): string {
  const sha = lockedSha(registry, "patrol", false);
  if (sha === null) throw new Error("patrol has no published pin");
  return sha;
}

/**
 * The credentials a module's `uses` are supposed to have received, named in its own secrets file: the proof that the
 * pairing of a case that installs the family happened at all. Values are never read, only the names.
 */
export function pairingGaps(
  manifests: readonly {
    id: string;
    uses?: readonly { name: string; secret: string }[];
    offers?: readonly { name: string }[];
  }[],
  secretsOf: (id: string) => string,
): string[] {
  // What the installed modules offer: a `uses` is paired when a provider for it exists, and only then does the consumer
  // owe a token. OmniPatrol alone installs without context or telemetry, and its tokens are not missing — they have no
  // provider to come from, and the deploy does not write one.
  const offered = new Set(manifests.flatMap((manifest) => (manifest.offers ?? []).map((offer) => offer.name)));
  const gaps: string[] = [];
  for (const manifest of manifests)
    for (const use of manifest.uses ?? []) {
      if (!offered.has(use.name)) continue;
      const name = `PATROL_${manifest.id.toUpperCase()}_${use.secret}`;
      const present = secretsOf(manifest.id)
        .split(/\r?\n/)
        .some((line) => line.startsWith(`${name}=`) && line.slice(name.length + 1).trim() !== "");
      if (!present) gaps.push(name);
    }
  return gaps;
}

/**
 * What a profile of the matrix is worth: `full` is a gate, `partial` and `blocked` are diagnostics that end green with an
 * annotation naming them — a release is green when everything it claims is supported passed — and any other word is a
 * mistake of the workflow, never a case to run.
 */
export function profileVerdict(profile: string): { annotation: "warning" | "notice" | null; message: string | null } {
  if (profile === "full") return { annotation: null, message: null };
  if (profile === "partial")
    return {
      annotation: "warning",
      message: "partial profile: this case is a diagnosis and not a gate of full support",
    };
  if (profile === "blocked")
    return { annotation: "notice", message: "blocked profile: this case needs a tool the runner does not have" };
  throw new Error(`'${profile}' is not a profile of this matrix (full, partial, blocked)`);
}

/**
 * The doctor failures a job may excuse, and only these: on x86_64 the sandbox image is built from arm64-only binaries,
 * so the gateway, its service and the image cannot be there — the module says so, and nothing else is forgiven. An
 * arm64 machine has no excuse at all, and a cause that is not one of these fails the job.
 */
export const X64_SANDBOX_CAUSE =
  /^FAIL omnipatrol\.doctor: FAIL\s+(the gateway (answers|speaks mTLS|listens on the loopback|service)|the image is here)/;

export function doctorExcuses(arch: string): readonly RegExp[] {
  return arch === "x64" ? [X64_SANDBOX_CAUSE] : [];
}

/**
 * The same x64 sandbox cause, line by line in OmniPatrol's own doctor output (where the general doctor collapses
 * it into one aggregated line): only the `openshell` and `sandbox image` checks may fail for this cause, and every
 * other line of that doctor — heartbeat included — has to pass.
 */
export function omniDoctorExcuses(arch: string): readonly RegExp[] {
  return arch === "x64" ? [/^FAIL\s+(openshell|sandbox image)\b/] : [];
}

export type LinuxStep = {
  /** What the step proves, in the log. */
  label: string;
  argv: string[];
  env: Record<string, string>;
  timeoutMs: number;
  /** What the step's exit code and output have to say. */
  expect:
    | "pending"
    | "clean"
    | "installed"
    | "removed"
    | "rotated"
    | "doctor"
    | "written"
    | "row"
    | "user"
    | "waiting"
    | "module-ok"
    | "omni-doctor";
  /** A statement the step needs on disk before it runs: the sentinel, written 0600 and removed after. */
  write?: { path: string; text: string };
  /** The modules a step needs configured before it runs, exactly: the ones that are installed plus its own. */
  modules?: string[];
  /** Where the step sits in the plan, so what it printed has a name of its own. */
  index?: number;
  /** What the command reads on stdin: a password handed to the shell's own CLI, never an argument and never a log. */
  stdin?: string;
};

/** The shell's own rule for a user name (`apps/shell/src/server/users.ts`): 3 to 32 of a-z, 0-9, ., _ and -. */
export const SHELL_USERNAME = /^[a-z0-9._-]{3,32}$/;
/** The role a disposable first user gets: it may drive a card, and it is removed at the end of the run. */
export const FIRST_USER_ROLE = "operator";

/** A first user of this run, named after it, so a leftover is recognisable and never collides with a real one. */
export function firstUserName(bytes: Uint8Array = randomBytes(4)): string {
  const name = `pilot${[...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`;
  if (!SHELL_USERNAME.test(name)) throw new Error("a shell user name is 3 to 32 of a-z, 0-9, ., _ and -");
  return name;
}

/** A password the shell accepts, made here and handed over on stdin: it is never an argument and never printed. */
export function firstUserPassword(bytes: Uint8Array = randomBytes(24)): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * The step that creates the first user of the shell, by the command `deploy.sh setup` itself runs (`apps/shell/src/cli.ts
 * user add`). Without it, `setup --check` reports `shell:first-user` as blocking and no login exists — and a check that
 * excused that would be excusing the absence of a user.
 */
export function firstUserStep(
  input: LinuxPlanInput,
  name = firstUserName(),
  password = firstUserPassword(),
): LinuxStep {
  return {
    label: "first user",
    argv: [
      process.execPath,
      join(input.home, ".patrol/current/patrol/apps/shell/src/cli.ts"),
      "user",
      "add",
      name,
      FIRST_USER_ROLE,
    ],
    // The shell's CLI reads its database URL from the home's own secrets file; nothing else of this process goes on.
    env: { HOME: input.home },
    timeoutMs: PROOF_MS,
    expect: "user",
    stdin: `${password}\n`,
  };
}

/**
 * The manager a case demanded, and the one the proof earned. A run that fell back to the deploy's supervised processes
 * has not proved systemd, and never passes itself off as if it had.
 */
export function managerProblem(manager: "platform" | "foreground", required: string): string | null {
  const wanted = required.trim();
  if (wanted === "") return null;
  if (wanted === "systemd" && manager !== "platform")
    return "systemd was required and the platform proof fell back to supervised processes: this run does not prove systemd";
  if (wanted !== "systemd") return `'${wanted}' is not a manager this job knows (systemd)`;
  return null;
}

export type LinuxPlanInput = {
  root: string;
  home: string;
  /** The engine and the shared PostgreSQL container: where a module's sentinel is written and looked for again. */
  engine?: { cli: string; postgres: string };
  /** One sentinel marker per module of the case, so a row is the run's own and not another run's. */
  markers?: Record<string, string>;
  /** Where the base is read from in a development lane: a checkout, or the bare remote `prepareRemote` made of one. */
  remote?: string;
  case: LinuxCase;
  /** The manager the platform job earned: `systemd --user` is the platform adapter's own, and needs no variable. */
  manager: "platform" | "foreground";
  /** A release validation installs the published pins, and reads no checkout of its own. */
  release: boolean;
};

const INSTALL_MS = 45 * 60 * 1000;
const PROOF_MS = 5 * 60 * 1000;
const REMOVE_MS = 10 * 60 * 1000;
/** What the job's step is given, from the matrix; the child gets two minutes less, and the diagnosis has them. */
const MINUTES_MARGIN = 2;
const MINIMUM_MS = 60_000;

/**
 * The budget of one child process: the step's own, or the matrix's minutes less the margin, whichever is smaller — never
 * a fixed number, because `all` measures about eighteen minutes and a number below that would cut it.
 */
export function childBudget(kindMs: number, minutes: number): number {
  const step = Number.isFinite(minutes) && minutes > 0 ? (minutes - MINUTES_MARGIN) * 60_000 : kindMs;
  return Math.max(MINIMUM_MS, Math.min(kindMs, step));
}

/** What one step did: its name, how long it took, and how it ended. The table the artifact carries. */
export type StepReport = { label: string; ms: number; exit: number | null; signal: string | null };

/** The deploy's wrapper is given what it needs and nothing else; it builds its own minimal environment. */
export function stepEnv(input: LinuxPlanInput): Record<string, string> {
  // A module pull request supplies its own bare remotes and a registry that pins both the base and the module: the
  // install must use those pins, not `main`, so `PATROL_LINUX_PINNED=1` turns the development head off.
  const pinned = !input.release && process.env.PATROL_LINUX_PINNED === "1";
  const remotes = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => key.startsWith("PATROL_INSTALL_REMOTE_")),
  ) as Record<string, string>;
  const install = input.release
    ? {}
    : pinned
      ? remotes
      : {
          PATROL_INSTALL_HEAD: "1",
          ...remotes,
          PATROL_INSTALL_REMOTE_PATROL: input.remote ?? input.root,
        };
  return {
    HOME: input.home,
    ...(input.manager === "foreground" ? { PATROL_SERVICE_MANAGER: "foreground" } : {}),
    ...install,
  };
}

/**
 * Every command of one case, in the order an operator would run them: the check that says what is missing, the
 * install, the check that says nothing is, an install that must change nothing, the doctor, a remove per module, and
 * the check that says they are gone again.
 */
export function linuxSteps(input: LinuxPlanInput): LinuxStep[] {
  const env = stepEnv(input);
  const deploy = (argv: string[]) => [join(input.root, "deploy", "deploy.sh"), ...argv];
  /** The base this job installed: a release installs its modules with it, from the registry the base carries. */
  const installed = (argv: string[]) => [join(input.home, ".patrol/current/patrol/deploy/deploy.sh"), ...argv];
  const steps: LinuxStep[] = [
    {
      label: "check before the install",
      argv: deploy(["setup", "--check"]),
      env,
      timeoutMs: PROOF_MS,
      expect: "pending",
    },
    { label: "install", argv: deploy(["install"]), env, timeoutMs: INSTALL_MS, expect: "installed" },
    // The base installs the shell but not a user; the supported path creates one, and the check below has to be clean
    // with a user that exists — `shell:first-user` is never excused.
    firstUserStep(input),
    { label: "check after the install", argv: deploy(["setup", "--check"]), env, timeoutMs: PROOF_MS, expect: "clean" },
    { label: "install again", argv: deploy(["install"]), env, timeoutMs: INSTALL_MS, expect: "installed" },
    { label: "doctor", argv: deploy(["doctor"]), env, timeoutMs: PROOF_MS, expect: "doctor" },
  ];
  if (input.release) {
    // A release validates the installed base: its own pin, and then the modules, read from the registry the base
    // carries — no second resolution of the base's SHA, and no development head.
    // The context module's own doctor, run in its installed tree: the general doctor discards the lifecycle
    // output, so only this proves `waiting` (no mirror yet) and then `ok` (the bridge synced it). Waiting is
    // asserted only in the contextpatrol-only case: with omnipatrol installed its bridge syncs the mirrors first,
    // so by the time contextpatrol installs the mirror is already there and `ok` is the honest expectation.
    const contextDoctor = ["bun", join(input.home, ".patrol/current/contextpatrol/apps/mcp/doctor.ts")];
    for (const id of input.case.modules) {
      steps.push({
        label: `install ${id} from the installed base`,
        argv: installed(["install", id]),
        env,
        timeoutMs: INSTALL_MS,
        expect: "installed",
      });
      if (id === "contextpatrol" && !input.case.modules.includes("omnipatrol"))
        steps.push({
          label: "doctor contextpatrol before the bridge syncs",
          argv: contextDoctor,
          env,
          timeoutMs: PROOF_MS,
          expect: "waiting",
        });
    }
    if (input.case.modules.length > 0) {
      steps.push({
        label: "check after the modules",
        argv: installed(["setup", "--check"]),
        env,
        timeoutMs: PROOF_MS,
        expect: "clean",
      });
      for (const id of input.case.modules)
        steps.push({
          label: `rotate ${id}`,
          argv: installed(["rotate", id]),
          env,
          timeoutMs: REMOVE_MS,
          expect: "rotated",
        });
      steps.push({
        label: "doctor after the modules",
        argv: installed(["doctor"]),
        env,
        timeoutMs: PROOF_MS,
        expect: "doctor",
      });
      if (input.case.modules.includes("omnipatrol"))
        steps.push({
          label: "doctor omnipatrol (direct)",
          argv: ["bash", join(input.home, ".patrol/current/omnipatrol/deployment/service/run.sh"), "doctor"],
          env,
          timeoutMs: PROOF_MS,
          expect: "omni-doctor",
        });
      if (input.case.modules.includes("contextpatrol") && input.case.modules.includes("omnipatrol"))
        steps.push({
          label: "doctor contextpatrol after the bridge syncs",
          argv: contextDoctor,
          env,
          timeoutMs: PROOF_MS,
          expect: "module-ok",
        });
    }
  }
  // A row in each module's own database: what "removing a module keeps its data" means, and what a reinstall has to
  // find again. A living PostgreSQL would prove nothing on its own.
  const sentinel = (id: string, action: "write" | "read") => {
    const marker = input.markers?.[id];
    if (input.engine === undefined || marker === undefined) return [];
    const file = sentinelPath(input.home, marker, action);
    return [
      {
        label: `${action} the sentinel of ${id}`,
        argv: sentinelArgv(input.engine, id, file),
        env,
        timeoutMs: PROOF_MS,
        expect: action === "write" ? ("written" as const) : ("row" as const),
        write: { path: file, text: `${sentinelStatement(marker, action)};\n` },
      },
    ];
  };
  for (const id of input.case.modules) steps.push(...sentinel(id, "write"));
  for (const id of input.case.modules)
    steps.push({ label: `remove ${id}`, argv: deploy(["remove", id]), env, timeoutMs: REMOVE_MS, expect: "removed" });
  if (input.case.modules.length > 0)
    steps.push({
      label: "check after the removals",
      argv: deploy(["setup", "--check"]),
      env,
      timeoutMs: PROOF_MS,
      expect: "pending",
    });
  // Reinstalled by the same pin, and the row is still there: the database was never the installation's to drop.
  const restored: string[] = [];
  for (const id of input.case.modules) {
    if (input.markers?.[id] === undefined) continue;
    restored.push(id);
    steps.push({
      label: `reinstall ${id}`,
      argv: input.release ? installed(["install", id]) : deploy(["install", id]),
      env,
      timeoutMs: INSTALL_MS,
      expect: "installed",
      // The modules that are back, and this one: nothing that was removed is still configured, or the deploy refuses
      // the install before it starts with "module … is configured but not installed".
      modules: [...restored],
    });
    steps.push(...sentinel(id, "read"));
  }
  return steps;
}

/** The table a run leaves in a module's database: one row, so that keeping the data is something to look for again. */
export const SENTINEL_TABLE = "patrol_e2e_sentinel";

/** A marker is sixteen hexadecimal characters and nothing else: it is written into a statement, never user text. */
export function markerOf(bytes: Uint8Array = randomBytes(8)): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * The statement that writes the sentinel, or reads it back. It is a file inside the container, as every statement of
 * the deploy is: `psql` never receives it as an argument.
 */
export function sentinelStatement(marker: string, action: "write" | "read"): string {
  if (!/^[0-9a-f]{16}$/.test(marker)) throw new Error("a sentinel marker is sixteen hexadecimal characters");
  if (action === "write")
    return [
      `create table if not exists ${SENTINEL_TABLE} (marker text primary key, written_at timestamptz not null default now())`,
      `insert into ${SENTINEL_TABLE} (marker) values ('${marker}') on conflict do nothing`,
    ].join(";\n");
  return `select count(*) from ${SENTINEL_TABLE} where marker = '${marker}'`;
}

/** Where the statement waits for the container: the installation's own backups folder, mounted as `/backups`. */
export function sentinelPath(home: string, marker: string, action: "write" | "read"): string {
  return join(home, ".patrol", "backups", `sentinel-${action}-${marker}.sql`);
}

/** `psql` in the shared container, on its own socket, against the module's own database. No password in the argv. */
export function sentinelArgv(engine: { cli: string; postgres: string }, module: string, file: string): string[] {
  return [
    engine.cli,
    "exec",
    engine.postgres,
    "psql",
    "--host",
    "/var/run/postgresql",
    "--username",
    "postgres",
    "--dbname",
    module,
    "--no-psqlrc",
    "--quiet",
    "--tuples-only",
    "--no-align",
    "--set",
    "ON_ERROR_STOP=1",
    "--file",
    `${BACKUPS_IN_CONTAINER}/${basename(file)}`,
  ];
}

/**
 * What the engine answers to three listings, and what of it belongs to the family. An engine that does not answer is a
 * failure of the proof, never an empty engine: silence is not cleanliness.
 */
export async function inventory(
  exec: (argv: string[]) => Promise<{ code: number; out: string; err: string }>,
  cli: string,
): Promise<{ containers: string; volumes: string; networks: string; problems: string[] }> {
  const problems: string[] = [];
  const read = async (verb: string[]): Promise<string> => {
    const result = await exec([cli, ...verb]);
    if (result.code !== 0) {
      const why = `${result.err} ${result.out}`.trim().split(/\r?\n/).filter(Boolean).at(-1) ?? `exit ${result.code}`;
      problems.push(`${[cli, ...verb].join(" ")}: ${why}`);
      return "";
    }
    return result.out;
  };
  return {
    containers: await read(["ps", "-a", "--format", "{{.Names}}"]),
    volumes: await read(["volume", "ls", "--format", "{{.Name}}"]),
    networks: await read(["network", "ls", "--format", "{{.Name}}"]),
    problems,
  };
}

/**
 * What the engine still holds of the family: containers, volumes and networks, as the engine lists them. Read after the
 * teardown, so an ephemeral resource that survived it is a failure of the cleanup and never a residue of the install.
 */
export function engineResidue(containers: string, volumes: string, networks: string): string[] {
  const names = (text: string) =>
    text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== "");
  return [
    ...names(containers).filter((name) => FAMILY_CONTAINER.test(name)),
    ...names(volumes).filter((name) => FAMILY_VOLUME.test(name)),
    ...names(networks).filter((name) => residueNetwork(name)),
  ];
}

/** The install records of a home, as an install left them: the proof that a second install changed nothing. */
export function recorded(home: string): Record<string, string> {
  const dir = join(home, ".patrol", "installed");
  if (!existsSync(dir)) return {};
  const found: Record<string, string> = {};
  for (const name of readdirSync(dir).sort()) found[name] = readFileSync(join(dir, name), "utf8");
  return found;
}

/**
 * The remote a development lane installs from. A pull request checks out a merge ref and leaves the worktree detached:
 * there is no `refs/heads/main` for the deploy to resolve the head of, so this makes a bare remote of the checkout with
 * that one ref at `HEAD` — the checkout itself is never written, and the deploy takes exactly the code under test,
 * through the same `git clone --mirror` it uses on github.com.
 */
export async function prepareRemote(checkout: string, work: string): Promise<string> {
  const remote = join(work, "remote.git");
  const run = (argv: string[]) => {
    const done = Bun.spawnSync(argv, { env: { ...process.env, GIT_TERMINAL_PROMPT: "0" } });
    if (done.exitCode !== 0) throw new Error(`${argv.join(" ")}: ${done.stderr.toString().trim()}`);
    return done.stdout.toString().trim();
  };
  run(["git", "init", "--quiet", "--bare", remote]);
  const head = run(["git", "-C", checkout, "rev-parse", "HEAD"]);
  run(["git", "-C", checkout, "push", "--quiet", remote, `HEAD:refs/heads/main`]);
  const pushed = run(["git", "--git-dir", remote, "rev-parse", "refs/heads/main"]);
  if (pushed !== head) throw new Error(`the remote's main is ${pushed} and the checkout is ${head}`);
  return remote;
}

/** What a step's own output has to say, or why it does not. */
export function verdict(
  step: LinuxStep,
  result: { code: number; out: string },
  excuses: readonly RegExp[] = [],
  omniExcuses: readonly RegExp[] = [],
): string | null {
  const lines = result.out.split(/\r?\n/);
  switch (step.expect) {
    case "pending":
      // A fresh home is missing the install; a home whose modules were removed is missing them again. The item that
      // blocks is named, so a `--check` that crashed as a failure is not read as a pending one.
      if (result.code !== 1) return `expected exit 1, got ${result.code}`;
      return lines.some((line) => line.startsWith("BLOCKING ")) ? null : "no blocking item was named";
    case "clean":
      return isCleanCheck(result) ? null : `the setup is still missing something: ${result.out.trim().slice(-600)}`;
    case "installed":
      return result.code === 0 ? null : `the install failed (exit ${result.code})`;
    case "removed":
      return result.code === 0 ? null : `the removal failed (exit ${result.code})`;
    case "rotated":
      return result.code === 0 ? null : `the rotation failed (exit ${result.code})`;
    case "written":
      return result.code === 0 ? null : `the statement was refused (exit ${result.code})`;
    case "user":
      return result.code === 0 ? null : `the shell refused the first user (exit ${result.code})`;
    case "row":
      return result.out.trim() === "1"
        ? null
        : `the sentinel is not in its database: psql answered '${result.out.trim()}'`;
    case "waiting":
      return result.code === 0 && /^waiting /m.test(result.out)
        ? null
        : `the contextpatrol doctor did not say waiting (exit ${result.code}): ${result.out.trim().slice(-400)}`;
    case "module-ok":
      return result.code === 0 && /^ok /m.test(result.out) && !/^(FAIL|waiting) /m.test(result.out)
        ? null
        : `the contextpatrol doctor did not say ok (exit ${result.code}): ${result.out.trim().slice(-400)}`;
    case "doctor": {
      const outcome = doctorOutcome(result.out, excuses);
      if (outcome.failed.length > 0) return `the doctor failed: ${outcome.failed.join("; ")}`;
      if (result.code !== 0 && outcome.allowed.length === 0)
        return `the doctor did not run (exit ${result.code}): ${result.out.trim().slice(-400)}`;
      return outcome.allowed.length === 0 ? null : `the doctor excused ${outcome.allowed.join("; ")}`;
    }
    case "omni-doctor": {
      // OmniPatrol's own doctor, line by line: a FAIL is forgiven only when it is the declared x64 sandbox cause.
      const failed = lines.filter((line) => line.startsWith("FAIL"));
      const unexcused = failed.filter((line) => !omniExcuses.some((pattern) => pattern.test(line)));
      if (unexcused.length > 0) return `the omnipatrol doctor failed: ${unexcused.join("; ")}`;
      if (result.code !== 0 && failed.length === 0)
        return `the omnipatrol doctor did not run (exit ${result.code}): ${result.out.trim().slice(-400)}`;
      return null;
    }
  }
}

/** How many steps have printed so far: what their logs are numbered by. */
let keptCount = 0;
/** Every step of this run, in order: what the artifact's table is made of. */
const reports: StepReport[] = [];

/** The home of the run, for the redaction of what a step prints: set before the first step, and never printed. */
const homeForReports = "";

/** The sha an installation record names, or null before one is written. */
function readInstalledSha(path: string): string | null {
  if (!existsSync(path)) return null;
  try {
    return (JSON.parse(readFileSync(path, "utf8")) as { sha?: string }).sha ?? null;
  } catch {
    return null;
  }
}

/** The family's own redaction: the values the installation wrote, in every form, and the shapes of a secret. */
export function redactRunOutput(home: string, text: string): string {
  if (home === "") return text;
  let clean = text;
  for (const value of secretValues(home)) clean = scrubSecret(clean, value);
  return redactText(clean);
}

/** The run's own report, for the artifact: what ran, where, against which pins, and on which engine. */
function runReport(input: {
  caseName: string;
  arch: string;
  profile: string;
  manager: string;
  home: string;
  inventory: { containers: string; volumes: string; networks: string };
  ports: Record<string, number | undefined>;
  baseSha: string | null;
}): Record<string, unknown> {
  const recorded = readdirSync(join(input.home, ".patrol", "installed")).filter((name) => name.endsWith(".json"));
  const installed: Record<string, string> = {};
  for (const name of recorded.sort()) {
    const state = JSON.parse(readFileSync(join(input.home, ".patrol", "installed", name), "utf8")) as { sha?: string };
    installed[name.replace(/\.json$/, "")] = state.sha ?? "";
  }
  return {
    case: input.caseName,
    arch: input.arch,
    profile: input.profile,
    manager: input.manager,
    baseSha: input.baseSha,
    installed,
    ports: input.ports,
    inventory: {
      containers: input.inventory.containers.split(/\r?\n/).filter(Boolean),
      volumes: input.inventory.volumes.split(/\r?\n/).filter(Boolean),
      networks: input.inventory.networks.split(/\r?\n/).filter(Boolean),
    },
    steps: reports,
  };
}

async function run(step: LinuxStep, root: string): Promise<{ code: number; out: string }> {
  if (step.write) {
    mkdirSync(dirname(step.write.path), { recursive: true, mode: 0o700 });
    writeFileSync(step.write.path, step.write.text, { mode: 0o600 });
  }
  const started = Date.now();
  const minutes = Number(process.env.PATROL_LINUX_MINUTES ?? "0");
  const child = Bun.spawn(step.argv, {
    cwd: root,
    env: { ...step.env, PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin" },
    stdin: step.stdin === undefined ? "ignore" : new TextEncoder().encode(step.stdin),
    stdout: "pipe",
    stderr: "pipe",
    timeout: childBudget(step.timeoutMs, minutes),
  });
  const [out, err, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  const report: StepReport = {
    label: step.label,
    ms: Date.now() - started,
    exit: code,
    signal: (child as unknown as { signalCode?: string | null }).signalCode ?? null,
  };
  reports.push(report);
  const ended = `exit=${String(report.exit)} signal=${report.signal ?? "none"} in ${report.ms}ms`;
  console.log(`== ${step.label}: ${ended}`);
  // A statement is never left behind: it was this run's own.
  if (step.write) rmSync(step.write.path, { force: true });
  const result = { code, out: `${out}\n${err}`.trim() };
  const redact = (text: string) => redactRunOutput(homeForReports, text);
  console.log(`== ${step.label}\n${redact(result.out.split(/\r?\n/).slice(-8).join("\n"))}`);
  // The whole output, kept where the job can upload it: a summary line and one failure is not evidence. The file is
  // numbered as the step is, so two steps with the same words never overwrite each other.
  const kept = process.env.RUNNER_TEMP ?? tmpdir();
  step.index ??= keptCount;
  keptCount += 1;
  try {
    writeFileSync(
      join(kept, `patrol-step-${String(step.index).padStart(2, "0")}-${step.label.replace(/[^a-z0-9]+/gi, "-")}.log`),
      result.out,
    );
  } catch {
    // A log that cannot be kept does not fail the step: the output is still printed in full below when it fails.
  }
  return result;
}

/** Every value the run's own secrets files hold, so that a diagnosis can print around them and never through them. */
export function secretValues(home: string): string[] {
  const dir = join(home, ".config", "patrol");
  if (!existsSync(dir)) return [];
  const values: string[] = [];
  for (const name of readdirSync(dir)) {
    if (!name.endsWith("secrets.env")) continue;
    for (const line of readFileSync(join(dir, name), "utf8").split(/\r?\n/)) {
      const at = line.indexOf("=");
      if (at > 0) values.push(line.slice(at + 1).trim());
    }
  }
  return values;
}

/**
 * What a failure shows: the engine's own view, the last lines of every container of the family, and the tail of each
 * unit log of this home — through the redaction of every value the installation's secrets files hold. A diagnosis that
 * cannot read one of them says so instead of failing.
 */
export async function diagnose(
  home: string,
  cli: string,
  exec: (argv: string[]) => Promise<{ code: number; out: string; err: string }>,
): Promise<string> {
  const sections: string[] = [];
  const listed = await exec([cli, "ps", "-a", "--format", "{{.Names}}"]).catch(() => null);
  if (listed === null || listed.code !== 0) sections.push(`# the engine did not list its containers`);
  else {
    const names = listed.out
      .split(/\r?\n/)
      .map((name) => name.trim())
      .filter((name) => FAMILY_CONTAINER.test(name));
    sections.push(`# containers: ${names.join(", ") || "none"}`);
    for (const name of names) {
      const logs = await exec([cli, "logs", "--tail", "40", name]).catch(() => null);
      sections.push(`# ${name}\n${logs === null ? "no answer" : `${logs.out}${logs.err}`.trim() || "empty"}`);
    }
  }
  const logsDir = join(home, ".patrol", "logs");
  if (existsSync(logsDir)) {
    for (const name of readdirSync(logsDir).sort()) {
      const text = readFileSync(join(logsDir, name), "utf8").split(/\r?\n/).slice(-40).join("\n");
      sections.push(`# ${name}\n${text.trim() || "empty"}`);
    }
  }
  // The family's own policy, not a second one: every value the installation wrote, in every form it could have taken —
  // the password inside a database URL included — and then the shapes of a secret in whatever else was printed.
  let text = sections.join("\n");
  for (const value of secretValues(home)) text = scrubSecret(text, value);
  return redactText(text);
}

/**
 * The module sets a case writes into `patrol.yaml`, in order. A deploy refuses a module that is configured and not
 * installed, so a release configures the set it has already installed plus the one it is about to: the base comes
 * first, and each module follows it through the base that is installed. Everything else is configured once, and the
 * first install brings the whole case.
 */
export function configuredSets(modules: readonly string[], release: boolean): string[][] {
  if (!release) return [modules.length === 0 ? [] : [...modules]];
  const sets: string[][] = [];
  const soFar: string[] = [];
  for (const id of modules) {
    soFar.push(id);
    sets.push([...soFar]);
  }
  return sets;
}

/** The configuration of a public home after its base exists: exactly these modules, and nothing else changes. */
export function withModules(home: string, modules: readonly string[]): void {
  for (const id of modules)
    if (id === "patrol" || !MODULES.includes(id)) throw new Error(`${id} is not a module of this installation`);
  const path = join(home, ".config", "patrol", "patrol.yaml");
  const text = readFileSync(path, "utf8");
  const before = JSON.parse(text) as Record<string, unknown>;
  // The same helper `prepareHome` uses: a module added later gets the same settings, the local backend above all.
  const sections = moduleSettings(modules, home);
  const next = `${JSON.stringify({ ...before, modules: sections }, null, 2)}\n`;
  // Proved before it is written, as every configuration of this family is.
  parsePatrolConfig(JSON.parse(next), home);
  writeFileSync(path, next, { mode: 0o600 });
}

const root = join(import.meta.dir, "../..");

async function main(): Promise<number> {
  if (!permitsRealInstall(process.env)) throw new Error("a real install runs in GitHub Actions only");
  const asked = linuxCase(process.env.PATROL_LINUX_CASE ?? "base", process.env.PATROL_LINUX_MODULES ?? "");
  const release = process.env.PATROL_LINUX_RELEASE === "1";
  const manager = process.env.PATROL_SERVICE_MANAGER === "foreground" ? "foreground" : "platform";
  const arch = process.env.PATROL_LINUX_ARCH ?? "x64";
  const excuses = doctorExcuses(arch);
  const omniExcuses = omniDoctorExcuses(arch);
  const work = mkdtempSync(join(process.env.RUNNER_TEMP ?? tmpdir(), "patrol-install-e2e-linux-"));
  const home = join(work, "home");
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const path = process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin";
  const exec = machineExec({ HOME: home, PATH: path });
  const kind: RuntimeKind = process.platform === "darwin" ? "apple" : "docker";
  const cli = kind === "apple" ? "container" : process.env[DOCKER_CLI_ENV]?.trim() || "docker";
  const registry = JSON.parse(readFileSync(join(root, "modules.json"), "utf8")) as unknown;
  let cleanupFailure: string | null = null;
  const managerFault = managerProblem(manager, process.env.PATROL_LINUX_REQUIRE_MANAGER ?? "");
  if (managerFault !== null) throw new Error(managerFault);
  // What a run of this job can leave behind is taken back before anything is installed, as it is after.
  const clean = async (when: string): Promise<void> => {
    try {
      await teardown({ run: (argv) => exec([...argv]), cli, state: join(home, ".patrol"), units: "foreground" });
    } catch (error) {
      // A teardown that did not run is never hidden: the run fails on it, and says why.
      cleanupFailure = `${when}: ${error instanceof Error ? error.message : String(error)}`;
      console.error(`teardown ${when} failed: ${cleanupFailure}`);
    }
  };
  await clean("before the install");
  try {
    // A machine that cannot build the module's sandbox says so before an hour of installing, and never fakes it.
    const gateway = (await exec(["sh", "-c", "command -v openshell-gateway"])).code === 0;
    const blocker = sandboxBlocker(asked.modules, arch, { openshellGateway: gateway });
    const declared = profileVerdict((process.env.PATROL_LINUX_PROFILE ?? "full").trim());
    if (blocker !== null) {
      // A case the matrix already declares blocked ends as an annotated success of a diagnostic — and only there: a
      // blocked cause in a full case is a real failure, and so is any cause the matrix did not declare.
      if (release && (process.env.PATROL_LINUX_PROFILE ?? "full").trim() === "blocked") {
        console.log(`::notice::${blocker}`);
        console.log(`blocked ${asked.name} on ${arch}: ${blocker}`);
        return 0;
      }
      throw new Error(blocker);
    }
    const revisions = revisionsOf(asked.modules, release, registry);
    const manifests = await moduleManifests({ exec, root, revisions, token: "", work });
    // A release has no namespace of its own to add: the base goes in first, in the family's default shape, and the
    // modules follow it through the base that is installed.
    // A development lane installs the code under test, and a release installs what was published: nothing local.
    const remote = release ? undefined : await prepareRemote(root, work);
    const plan = planPorts(release ? [] : manifests, release ? "" : runNamespace());
    // The names an installation uses follow the plan: a base alone keeps the family's, a case with modules has its own.
    const names = installationNames(plan.namespace);
    const conflict = await portConflict(plan);
    if (conflict !== null) throw new Error(conflict);
    // A public home: the configuration and the ports, and no GitHub App — every read is anonymous.
    prepareHome(home, release ? [] : asked.modules, null, plan);
    console.log(
      `case ${asked.name}: modules ${asked.modules.join(",") || "none"}, manager ${manager}, release ${release}, arch ${arch}`,
    );
    // What this run proves and what it only discovers, said out loud instead of left to a guess.
    if (manager === "foreground")
      console.log(
        "::warning::this runner has no user service manager: the case runs on the deploy's supervised processes, and systemd is not proved",
      );
    // The provider of the CI home answers discovery and nothing else: no agent runs in this job, on any platform.
    console.log(
      `harness: ${(process.env.PATROL_LINUX_HARNESS ?? "").trim() === "none" ? "none (the module's own discovery decides)" : "a discovery-only provider; no agent runs"}`,
    );
    if (excuses.length > 0)
      console.log(
        `::warning::partial profile on ${arch}: only the sandbox causes of OmniPatrol are excused, so this is a diagnosis and not a full-support gate`,
      );

    // Where a module's sentinel is written, and one marker per module of this case.
    const engine = { cli, postgres: names.postgres };
    const markers = Object.fromEntries(asked.modules.map((id) => [id, markerOf()]));
    // The module sets this case writes, in the order the plan installs them.
    const sets = configuredSets(asked.modules, release);
    let configured = 0;
    const installed: string[] = [];
    const planSteps = linuxSteps({
      root,
      home,
      ...(remote ? { remote } : {}),
      engine,
      markers,
      case: asked,
      manager,
      release,
    });
    for (const step of planSteps) {
      // The modules are added to the configuration once the base that installs them is there: one release, one pin,
      // and never a module that is configured and not yet installed.
      if (step.modules !== undefined) withModules(home, step.modules);
      if (release && step.label.startsWith("install ") && step.label !== "install" && step.label !== "install again") {
        const next = sets[configured];
        if (next === undefined) throw new Error(`${step.label}: no module set left to configure`);
        withModules(home, next);
        configured += 1;
      }
      const previous = recorded(home);
      const result = await run(step, root);
      const problem = verdict(step, result, excuses, omniExcuses);
      if (problem !== null) {
        // Every line of what the step printed, not the last eight: a failure of a hundred tests is not a summary.
        console.log(
          `== ${step.label}: the whole output follows\n${redactRunOutput(home, result.out)}\n== ${step.label}: end of the output`,
        );
        throw new Error(`${step.label}: ${problem}`);
      }
      if (step.label === "install again" && JSON.stringify(previous) !== JSON.stringify(recorded(home)))
        throw new Error("the second install changed the installation record");
      if (step.expect === "clean") for (const line of excusedPending(result.out)) console.log(`ok ${line}`);
      if (step.label.startsWith("install ") && step.label !== "install" && step.label !== "install again")
        installed.push(asked.modules[installed.length] ?? "");
      if (step.expect === "doctor" || step.expect === "omni-doctor") {
        const patterns = step.expect === "doctor" ? excuses : omniExcuses;
        for (const line of result.out.split(/\r?\n/).filter((line) => line.startsWith("FAIL")))
          if (patterns.some((pattern) => pattern.test(line))) console.log(`ok excused on ${arch}: ${line}`);
        // A doctor runs after each install, so it sees the modules that are there now: the base doctor sees none, the
        // Omni-alone doctor sees no provider for context or telemetry, and the `all` doctor sees both.
        const present = manifests.filter((manifest) =>
          existsSync(join(home, ".patrol", "installed", `${manifest.id}.json`)),
        );
        const gaps = pairingGaps(present, (id) =>
          existsSync(join(home, ".config", "patrol", `${id}-secrets.env`))
            ? readFileSync(join(home, ".config", "patrol", `${id}-secrets.env`), "utf8")
            : "",
        );
        if (gaps.length > 0) throw new Error(`the pairing left no ${gaps.join(", ")}`);
        const offered = [...new Set(present.flatMap((manifest) => (manifest.offers ?? []).map((offer) => offer.name)))];
        console.log(
          `ok pairing: modules ${present.map((manifest) => manifest.id).join(",") || "none"}; offered ${offered.join(",") || "none"}`,
        );
      }
      // A remove takes the module and leaves the installation: the base still runs, and its data is still there.
      if (step.expect === "removed") {
        const listed = await inventory((argv) => exec(argv), cli);
        if (listed.problems.length > 0) throw new Error(`the engine did not answer: ${listed.problems.join("; ")}`);
        if (!listed.containers.split(/\r?\n/).some((name) => name.trim() === names.postgres))
          throw new Error(`the base's ${names.postgres} is gone after removing ${step.label.replace("remove ", "")}`);
        if (!existsSync(join(home, ".patrol", "installed", "patrol.json")))
          throw new Error(`the base's record is gone after removing ${step.label.replace("remove ", "")}`);
        console.log(`ok the base still runs after ${step.label}`);
      }
    }
    // The case reached its end: a supported one is a gate, and a partial one is a diagnostic that says so and is green.
    // A failure earlier in this run already left by its own error, so a red job is always a real one.
    if (declared.message !== null) {
      console.log(`::${declared.annotation}::${declared.message} (${asked.name} on ${arch})`);
      console.log(`diagnostic ${asked.name} on ${arch}: ${declared.message}`);
    }
    if (release && installed.join(",") !== asked.modules.join(","))
      throw new Error(
        `the plan installed ${installed.join(",") || "no module"} and the case asks for ${asked.modules.join(",")}`,
      );
    // The base ran the pin it was published at: no second resolution of its own SHA.
    if (release) {
      const installedSha = JSON.parse(recorded(home)["patrol.json"] ?? "{}").sha;
      if (installedSha !== basePin(registry))
        throw new Error(`the base is ${installedSha} and its published pin is ${basePin(registry)}`);
      console.log(`ok the base runs its own pin ${installedSha}`);
    }
    return 0;
  } catch (error) {
    console.error(
      `\ndiagnosis:\n${await diagnose(home, cli, (argv) => exec(argv)).catch(() => "the diagnosis failed")}`,
    );
    throw error;
  } finally {
    // The artifact: what ran, the pins that ran it, the ports, the manager and what the engine held.
    try {
      const listed = await inventory((argv) => exec(argv), cli);
      const config = parsePatrolConfig(
        JSON.parse(readFileSync(join(home, ".config", "patrol", "patrol.yaml"), "utf8")),
        home,
      );
      const report = runReport({
        caseName: asked.name,
        arch,
        profile: (process.env.PATROL_LINUX_PROFILE ?? "full").trim(),
        manager,
        home,
        inventory: listed,
        ports: {
          postgres: config.postgres.port,
          testPort: config.postgres.test_port,
          shell: config.shell.port,
        },
        baseSha: readInstalledSha(join(home, ".patrol", "installed", "patrol.json")),
      });
      const kept = process.env.RUNNER_TEMP ?? tmpdir();
      writeFileSync(join(kept, "patrol-run.json"), `${JSON.stringify(report, null, 2)}\n`);
      console.log(`== run report\n${JSON.stringify(report, null, 2)}`);
    } catch (failure) {
      console.error(
        `the run report could not be written: ${failure instanceof Error ? failure.message : String(failure)}`,
      );
    }
    await clean("after the run");
    // The engine has to be empty of this run's names — and a teardown that failed is the failure to report, not a
    // residue that hides it.
    const listed = await inventory((argv) => exec(argv), cli);
    const residue = engineResidue(listed.containers, listed.volumes, listed.networks);
    // No process of this instance is left either: every unit that was registered is stopped, and no pidfile survives.
    const foreground = join(home, ".patrol", "foreground");
    const unitPidfiles = existsSync(foreground) ? readdirSync(foreground).filter((name) => name.endsWith(".pid")) : [];
    const problems = [
      cleanupFailure,
      listed.problems.length > 0 ? `the engine did not answer: ${listed.problems.join("; ")}` : null,
      residue.length > 0 ? `the engine still holds ${residue.join(", ")}` : null,
      unitPidfiles.length > 0 ? `the instance still has unit pidfiles: ${unitPidfiles.join(", ")}` : null,
    ].filter((problem): problem is string => problem !== null);
    if (problems.length > 0) console.error(`::error::${problems.join("; ")}`);
    rmSync(work, { recursive: true, force: true });
    if (problems.length > 0) process.exitCode = 1;
  }
}

if (import.meta.main) {
  const code = await main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    return 1;
  });
  process.exit(code === 0 && process.exitCode !== undefined ? process.exitCode : code);
}
