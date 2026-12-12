/**
 * `patrol setup [--check]`: the seven steps that take a bare machine to an installation, in order, each one skipped
 * when it is already done. With no terminal it asks nothing and prints what is missing; `--check` prints the same list
 * and changes nothing. A secret is never asked here: the shell's own CLI takes the password of the first user, and the
 * GitHub App is created by the module that needs one, never by a copy of its flow.
 */
import { existsSync, readFileSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { isAbsolute, join } from "node:path";
import { parse, stringify } from "yaml";
import { type PatrolConfig, type PendingItem, parsePatrolConfig, parsePendingItem } from "../contract/config/config.ts";
import { MANIFEST_FILE, readManifest } from "../contract/module/manifest.ts";
import { parseConfig } from "./config.ts";
import { doctor as doctorRun } from "./doctor.ts";
import { APP_KEYS, accessOfFile, accessProblem } from "./github-access.ts";
import { firstInstall } from "./install.ts";
import { installedIds } from "./installed.ts";
import { installedPort, moduleEnv } from "./lifecycle.ts";
import { type MachineDeps, readInstalled } from "./machine.ts";
import { BASE_MODULES, MODULES, type Module } from "./plan.ts";
import { readEnvFile, setEnvValue, writePrivate } from "./postgres.ts";
import { type Prerequisite, prerequisites } from "./prereq.ts";

export type Prompt = (question: string, options?: { fallback?: string }) => Promise<string>;
/** A command that inherits the terminal: the only kind a module's own `setup` may be. */
export type Interactive = (command: string, cwd: string, env: Record<string, string>) => Promise<number>;

export type SetupOptions = {
  check?: boolean;
  tty?: boolean;
  prompt?: Prompt;
  interactive?: Interactive;
  bun?: string;
  prerequisites?: (deps: MachineDeps, config: PatrolConfig | null) => Promise<Prerequisite[]>;
  install?: (deps: MachineDeps, bun: string, modules: readonly Module[]) => Promise<void>;
  doctor?: (deps: MachineDeps) => Promise<{ lines: string[]; code: number }>;
  log?: (line: string) => void;
};

export type SetupRun = { lines: string[]; pending: PendingItem[]; code: number };

const ASKED = {
  PATROL_APP_ID: "the number the App answers with",
  PATROL_APP_KEY_FILE: "the absolute path of its private key",
  PATROL_APP_INSTALLATION: "the number of its installation on the owner",
} as const;
/** The shell's own rule for a user name, from `apps/shell/src/server/users.ts`. */
const USERNAME = /^[a-z0-9._-]{3,32}$/;
const INSTANCE = /^[a-z][a-z0-9-]{1,30}$/;
const SHELL_CLI = join("apps", "shell", "src", "cli.ts");

const item = (id: string, title: string, how = "patrol setup", blocking = true): PendingItem => ({
  id,
  title,
  how,
  blocking,
});
const listed = (entry: PendingItem): string =>
  `${entry.blocking ? "BLOCKING" : "optional"} ${entry.id}: ${entry.title} (${entry.how})`;

/** The last line a command printed: the one that names the cause. */
function why(result: { out: string; err: string }): string {
  return (
    (result.err.trim() || result.out.trim())
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== "")
      .at(-1) ?? "it failed"
  );
}

const split = (text: string): string[] => text.split(/[,\s]+/).filter((part) => part !== "");

/**
 * The checks a branch PR of patrol really runs, and the default this setup offers: each matrix leg is a separate
 * check named by shard and OS, plus `hostile-host`. There is no `lint` or `build` check, and the release,
 * preflight, alert and install workflows do not run on a branch PR. Names are exact — a required name that never
 * runs blocks forever, which on an account without arm runners is exactly what the two arm legs would do.
 */
export const DEFAULT_REQUIRED_CHECKS = [
  "test (shard 1, ubuntu-24.04)",
  "test (shard 1, ubuntu-24.04-arm)",
  "test (shard 2, ubuntu-24.04)",
  "test (shard 2, ubuntu-24.04-arm)",
  "hostile-host",
] as const;

/** Check names carry spaces, parentheses and a comma, so they are separated by semicolons. */
const splitChecks = (text: string): string[] =>
  text
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part !== "");

/** The name this machine suggests for the installation: its own, in the shape the contract accepts. */
export function instanceSuggestion(): string | undefined {
  const slug = hostname()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 31);
  return INSTANCE.test(slug) ? slug : undefined;
}

/**
 * One line of the terminal at a time, from a reader of its own: an answer that arrives with the next one in it does
 * not lose the next question's answer.
 */
function lineReader(): () => Promise<string> {
  const reader = Bun.stdin.stream().getReader();
  const decoder = new TextDecoder();
  let buffered = "";
  return async () => {
    for (;;) {
      const at = buffered.indexOf("\n");
      if (at >= 0) {
        const line = buffered.slice(0, at);
        buffered = buffered.slice(at + 1);
        return line.replace(/\r$/, "");
      }
      const { done, value } = await reader.read();
      if (done || !value) {
        const rest = buffered;
        buffered = "";
        return rest.replace(/\r$/, "");
      }
      buffered += decoder.decode(value, { stream: true });
    }
  };
}

let terminal: ReturnType<typeof lineReader> | null = null;
/** The terminal is only ever opened by a question, so a run that asks nothing never touches it. */
async function readLine(): Promise<string> {
  if (terminal === null) terminal = lineReader();
  return terminal();
}

/** One question on the terminal, with the fallback in it, so an answer of Enter is the fallback. */
export async function terminalPrompt(question: string, options: { fallback?: string } = {}): Promise<string> {
  const fallback = options.fallback;
  process.stdout.write(`${question}${fallback === undefined || fallback === "" ? "" : ` [${fallback}]`}: `);
  return (await readLine()).trim();
}

/** A command the operator takes part in: the terminal is inherited, so what it asks is not this process's business. */
export async function runInteractive(command: string, cwd: string, env: Record<string, string> = {}): Promise<number> {
  const child = Bun.spawn(["sh", "-c", command], {
    cwd,
    env: {
      HOME: homedir(),
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      LC_ALL: "en_US.UTF-8",
      ...env,
    },
    stdin: "inherit",
    stdout: "inherit",
    stderr: "inherit",
  });
  return child.exited;
}

type Step = {
  name: string;
  /** What this step needs of an earlier one; a step that says so is not a step that passed. */
  waits?: string;
  /** What is still missing, found without changing anything. Null when an earlier step has to go first. */
  survey(): Promise<PendingItem[] | null>;
  /** Do it. A step with nothing to do — a tool nobody installed, a doctor that only reports — has no `act`. */
  act?(): Promise<void>;
};

export async function setup(deps: MachineDeps, options: SetupOptions = {}): Promise<SetupRun> {
  const at = deps.layout;
  const lines: string[] = [];
  const pending: PendingItem[] = [];
  const say = (line: string) => {
    lines.push(line);
    (options.log ?? (() => {}))(line);
  };
  const prompt = options.prompt ?? terminalPrompt;
  const interactive = options.interactive ?? runInteractive;
  /**
   * One question and its answer. The fallback is applied here and not by whatever reads the terminal, so an answer of
   * Enter means the same thing in a test and on a machine; a question with no fallback has to be answered.
   */
  const ask = async (question: string, fallback?: string): Promise<string> => {
    const answer = (await prompt(question, fallback === undefined ? {} : { fallback })).trim();
    if (answer !== "") return answer;
    if (fallback !== undefined) return fallback;
    throw new Error(`${question}: an answer is required`);
  };
  const check = options.check === true;
  const tty = options.tty ?? Boolean(process.stdin.isTTY);
  const acting = !check && tty;
  const bun = options.bun ?? process.execPath;

  /** The configuration as it stands now: a step before this one may have written it. */
  const patrol = (): PatrolConfig | null =>
    existsSync(at.config) ? parseConfig(readFileSync(at.config, "utf8"), at.home).patrol : null;
  const optional = () => MODULES.filter((id) => !BASE_MODULES.includes(id));
  const installedModules = (): string[] => {
    const installed = installedIds(at);
    const unknown = installed.filter((id) => !MODULES.includes(id) && id !== "patrol").sort();
    return [...MODULES.filter((id) => installed.includes(id) && id !== "patrol"), ...unknown];
  };

  /** What one installed module says is still missing, in its own words and through its own command. */
  async function modulePending(id: string): Promise<PendingItem[]> {
    const state = readInstalled(at.installed(id));
    const tree = at.current(id);
    if (!state || !existsSync(join(tree, MANIFEST_FILE))) return [];
    const manifest = readManifest(tree);
    const command = manifest.lifecycle.pending;
    if (command === undefined) return [];
    const port = state.url ? installedPort(state.url) : manifest.listen.port;
    // `lifecycle` runs a command and throws; this one has to read what the module printed, so it asks the port itself.
    const result = await deps.exec(["sh", "-c", command], {
      cwd: tree,
      env: moduleEnv(at, manifest, port),
    });
    if (result.code !== 0) return [item(`pending:${id}`, `${id} could not say what is missing: ${why(result)}`)];
    return result.out
      .split(/\r?\n/)
      .filter((line) => line.trim() !== "")
      .map((line) => parsePendingItem(line));
  }

  const steps: Step[] = [
    {
      name: "prerequisites",
      async survey() {
        const found = await (options.prerequisites ?? prerequisites)(deps, patrol());
        return found
          .filter((entry) => !entry.ok)
          .map((entry) => item(entry.id, `${entry.title}: ${entry.detail}`, entry.fix));
      },
    },
    {
      name: "patrol.yaml",
      async survey() {
        if (!existsSync(at.config)) return [item("config:patrol.yaml", `Write ${at.config}`)];
        try {
          parseConfig(readFileSync(at.config, "utf8"), at.home);
          return [];
        } catch (error) {
          return [item("config:patrol.yaml", error instanceof Error ? error.message : "patrol.yaml is not readable")];
        }
      },
      async act() {
        const instance = await ask("The name of this installation", instanceSuggestion());
        const owner = await ask("The GitHub owner of the App and of the repositories");
        const operator = await ask("The GitHub login that gives commands and updates the Patrol", owner);
        const checks = splitChecks(
          await ask(
            "The checks that must be green before an update (empty for the patrol branch checks)",
            DEFAULT_REQUIRED_CHECKS.join("; "),
          ),
        );
        const repositories: Record<string, { operators: string[]; required_checks: string[] }> = {};
        for (;;) {
          const name = await ask("A repository the agents work on (owner/name, empty to finish)", "");
          if (name === "") break;
          // The patrol branch checks are the deploy repository's own CI; an operator repository runs its own
          // checks, so it starts with none required instead of a policy that can never go green there.
          repositories[name] = { operators: [operator], required_checks: [] };
        }
        const chosen = split(await ask(`The modules to install (${optional().join(", ")}, empty for none)`, ""));
        const unknown = chosen.filter((id) => !optional().includes(id));
        if (unknown.length > 0) throw new Error(`${unknown[0]} is not a module of this installation`);
        const document = stringify({
          version: 1,
          instance,
          github: { owner },
          deploy: { operators: [operator], required_checks: checks },
          repositories,
          ...(chosen.length === 0 ? {} : { modules: Object.fromEntries(chosen.map((id) => [id, {}])) }),
        });
        // Proved before it is written: a refusal names the key the operator answered wrong, and nothing is left behind.
        parsePatrolConfig(parse(document), at.home);
        writePrivate(at.config, document);
        say(`  wrote ${at.config}`);
      },
    },
    {
      name: "github-app",
      async survey() {
        // The App is independent of patrol.yaml: an installation without either is missing both.
        const secrets = readEnvFile(at.secrets);
        const access = accessOfFile((key) => secrets.get(key));
        // A public installation has no App and is missing nothing: it reads the public repositories anonymously.
        if (access.mode === "anonymous") {
          say(
            "  no GitHub App: the public repositories are read anonymously; a card or a private repository needs one",
          );
          return [];
        }
        // Half an App is a configuration that stopped halfway, and it is named key by key.
        const problem = accessProblem(access);
        if (problem !== null) return [item("github-app", `${problem}, in ${at.secrets}`)];
        return [];
      },
      async act() {
        say("  The App is created where the repositories are; this deploy only takes down what it is given.");
        say("  A module that runs cards creates one from its own setup, and that flow is never copied here.");
        say("  An installation that stays public keeps none of these keys: reads are anonymous.");
        const values: Record<string, string> = {};
        for (const key of APP_KEYS) values[key] = await ask(`${key}, ${ASKED[key]}`);
        if (!/^[0-9]+$/.test(values.PATROL_APP_ID ?? "")) throw new Error("PATROL_APP_ID is a number");
        if (!/^[0-9]+$/.test(values.PATROL_APP_INSTALLATION ?? ""))
          throw new Error("PATROL_APP_INSTALLATION is a number");
        const key = values.PATROL_APP_KEY_FILE ?? "";
        if (!isAbsolute(key) || !existsSync(key))
          throw new Error("PATROL_APP_KEY_FILE is the absolute path of a private key that is there");
        for (const value of APP_KEYS) setEnvValue(at.secrets, value, values[value] ?? "");
        // The install that follows clones with these: the file is written for the next run, the environment is for this one.
        for (const value of APP_KEYS) process.env[value] = values[value];
      },
    },
    {
      name: "install",
      waits: "patrol.yaml",
      async survey() {
        const config = patrol();
        if (config === null) return null;
        const unknown = Object.keys(config.modules).filter((id) => !MODULES.includes(id));
        if (unknown.length > 0)
          return [item(`config:modules.${unknown[0]}`, `${unknown[0]} is configured but is not a module here`)];
        const wanted = [...BASE_MODULES, ...Object.keys(config.modules)];
        return wanted
          .filter((id) => readInstalled(at.installed(id)) === null)
          .map((id) => item(`install:${id}`, `Install ${id}`));
      },
      async act() {
        const config = patrol();
        if (config === null) return;
        const requested = Object.keys(config.modules).filter((id) => readInstalled(at.installed(id)) === null);
        say(`  installing ${[...BASE_MODULES, ...requested].join(", ")}`);
        await (options.install ?? firstInstall)(deps, bun, requested);
      },
    },
    {
      name: "first user",
      waits: "the install",
      async survey() {
        if (readInstalled(at.installed("patrol")) === null) return null;
        const result = await deps.exec(["bun", join(at.current("patrol"), SHELL_CLI), "user", "list"]);
        if (result.code !== 0)
          return [item("shell:first-user", `the shell's users could not be listed: ${why(result)}`)];
        return result.out.trim() === "" ? [item("shell:first-user", "The shell has no user")] : [];
      },
      async act() {
        const username = await ask("The name of the first user of the shell");
        if (!USERNAME.test(username)) throw new Error("a user name takes 3 to 32 of a-z, 0-9, ., _ and -");
        const role = await ask("Its role (operator or viewer)", "operator");
        if (role !== "operator" && role !== "viewer") throw new Error("a role is operator or viewer");
        const tree = at.current("patrol");
        // The password is asked by the shell's own CLI, on this terminal: it never passes through the deploy.
        const command = `bun ${join(tree, SHELL_CLI)} user add ${username} ${role}`;
        if ((await interactive(command, tree, {})) !== 0) throw new Error("the shell refused the user");
      },
    },
    {
      name: "modules",
      async survey() {
        const found: PendingItem[] = [];
        for (const id of installedModules()) found.push(...(await modulePending(id)));
        return found;
      },
      async act() {
        for (const id of installedModules()) {
          if (!(await modulePending(id)).some((entry) => entry.blocking)) continue;
          const state = readInstalled(at.installed(id));
          const tree = at.current(id);
          const manifest = readManifest(tree);
          const command = manifest.lifecycle.setup;
          if (command === undefined || !state?.url)
            throw new Error(`${id} says something is missing and has no setup of its own to run`);
          say(`  ${id} runs its own setup`);
          const code = await interactive(command, tree, moduleEnv(at, manifest, installedPort(state.url)));
          if (code !== 0) throw new Error(`${id} setup failed`);
        }
      },
    },
    {
      name: "doctor",
      waits: "the install",
      async survey() {
        if (readInstalled(at.installed("patrol")) === null) return null;
        const run = await (options.doctor ?? doctorRun)(deps);
        for (const line of run.lines) say(`  ${line}`);
        const failed = run.lines.filter((line) => line.startsWith("FAIL")).length;
        return failed === 0
          ? []
          : [item("doctor", `${failed} of the installation's checks failed`, "deploy.sh doctor")];
      },
    },
  ];

  for (const step of steps) {
    try {
      let missing = await step.survey();
      if (missing === null) {
        // Not a pass: this step needs an earlier one, which has already said what it is missing.
        say(`-- ${step.name}: after ${step.waits ?? "an earlier step"}`);
        continue;
      }
      if (missing.length === 0) {
        say(`ok ${step.name}`);
        continue;
      }
      if (!acting || step.act === undefined) {
        for (const entry of missing) say(`FAIL ${step.name}: ${entry.title}`);
        pending.push(...missing);
        // A check reports every step; a run that cannot go on stops at the first thing it cannot do.
        if (acting && missing.some((entry) => entry.blocking)) break;
        continue;
      }
      say(`== ${step.name}`);
      await step.act();
      missing = await step.survey();
      if (missing === null || missing.length === 0) {
        say(`ok ${step.name}`);
        continue;
      }
      for (const entry of missing) say(`FAIL ${step.name}: ${entry.title}`);
      pending.push(...missing);
      if (missing.some((entry) => entry.blocking)) break;
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      say(`FAIL ${step.name}: ${detail}`);
      pending.push(item(`setup:${step.name}`, detail));
      break;
    }
  }

  if (pending.length === 0) say("nothing is missing");
  else for (const entry of pending) say(listed(entry));
  const blocking = pending.some((entry) => entry.blocking);
  // `--check` and a run without a terminal print the same list; only the code tells them apart.
  return { lines, pending, code: acting ? (blocking ? 1 : 0) : check ? (blocking ? 1 : 0) : 2 };
}
