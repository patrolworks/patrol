#!/usr/bin/env bun
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
/**
 * The databases of the installation, one command each:
 *
 *   db provision <module>          the role and the database of a module, and its URL in the module's secrets file
 *   db backup <module>             a `pg_dump` of one database in the installation's backups folder
 *   db restore <module> <dump>     reads a dump back into its database
 *   db test [up|down]              a disposable Postgres for the test suites, and the export line
 *
 * `deploy.sh db ...` reaches it through `main.ts`; the file also runs directly. Every command takes
 * `--runtime auto|apple|docker` instead of guessing.
 */
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import {
  type ContainerRuntime,
  installationNames,
  isRuntimeKind,
  type RuntimeChoice,
  runtimeOf,
} from "../contract/runtime/index.ts";
import { parseConfig } from "./config.ts";
import { type Layout, layout } from "./layout.ts";
import { MODULES, type Module } from "./plan.ts";
import { IMAGE, isPortInUse, postgres, readEnvFile, writePrivate } from "./postgres.ts";

const USAGE =
  "usage: db provision <module> | db backup <module> | db restore <module> <dump> | db test [up|down] | --runtime auto|apple|docker";

/** The real executor: nothing of this process's environment goes on, and a secret never becomes an argument. */
const exec = async (
  argv: readonly string[],
  options: { stdin?: string; timeoutMs?: number } = {},
): Promise<{ code: number; out: string; err: string }> => {
  const child = Bun.spawn([...argv], {
    stdin: options.stdin === undefined ? "ignore" : new TextEncoder().encode(options.stdin),
    stdout: "pipe",
    stderr: "pipe",
    env: {
      PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
      HOME: process.env.HOME ?? homedir(),
    },
    timeout: options.timeoutMs ?? 10 * 60 * 1000,
  });
  const [out, err, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { code, out, err };
};

export type Parsed = { command: string; rest: string[]; runtime: RuntimeChoice };

export function parseArgs(argv: readonly string[]): Parsed {
  const rest: string[] = [];
  let runtime: RuntimeChoice = "auto";
  for (let index = 0; index < argv.length; index += 1) {
    const item = argv[index] ?? "";
    if (item !== "--runtime") {
      rest.push(item);
      continue;
    }
    const value = argv[index + 1] ?? "";
    if (value !== "auto" && !isRuntimeKind(value)) throw new Error(`unknown runtime ${value}: ${USAGE}`);
    runtime = value;
    index += 1;
  }
  const [command = "", ...others] = rest;
  return { command, rest: others, runtime };
}

/** The module named on the command line, checked against the registry: a typo never provisions a stray database. */
export function moduleOf(name: string | undefined): Module {
  if (!name) throw new Error(USAGE);
  const found = MODULES.find((module) => module === name);
  if (!found) throw new Error(`unknown module ${name}: choose from ${MODULES.join(", ")}`);
  return found;
}

export type DbDeps = {
  runtime: ContainerRuntime;
  layout: Layout;
  say(line: string): void;
  /** The loopback probe of a port, and the pause of a bounded wait: the real ones, or a test's own. */
  portInUse?: (port: number) => Promise<boolean>;
  sleep?: (ms: number) => Promise<void>;
};

/** The database commands, over a runtime, so every one of them is checked with a fake executor. */
export async function dbCommand(argv: readonly string[], deps: DbDeps): Promise<number> {
  const { command, rest } = parseArgs(argv);
  const component = postgres({ runtime: deps.runtime, layout: deps.layout });
  if (command === "provision") {
    const module = moduleOf(rest[0]);
    // The URL is written to the module's secrets file; what is printed is only what changed.
    deps.say(`${module}: database ${await component.provision(module)}`);
    return 0;
  }
  if (command === "backup") {
    const module = moduleOf(rest[0]);
    deps.say(await component.backup(module));
    return 0;
  }
  if (command === "restore") {
    const module = moduleOf(rest[0]);
    const dump = rest[1];
    if (!dump) throw new Error(USAGE);
    await component.restore(module, dump);
    deps.say(`${module}: restored from ${dump}`);
    return 0;
  }
  throw new Error(USAGE);
}

export const TEST_CONTAINER = "patrol-db-test";
export const TEST_PORT = 55432;
const TEST_SECRETS = "db-test.env";

/**
 * The disposable database is named by the namespace, and labelled with it. A default installation has no namespace:
 * the label is then derived from its home, so two default homes on one machine do not take each other's container for
 * theirs when either side says `down`.
 */
export function testDatabase(at: Layout): { name: string; port: number; owner: string; defaultInstallation: boolean } {
  const config = existsSync(at.config) ? parseConfig(readFileSync(at.config, "utf8"), at.home).patrol : undefined;
  const namespace = config?.namespace;
  const owner = namespace ?? `patrol-${createHash("sha256").update(resolve(at.home)).digest("hex").slice(0, 12)}`;
  return {
    name: installationNames(namespace).testDatabase,
    port: config?.postgres.test_port ?? TEST_PORT,
    owner,
    defaultInstallation: namespace === undefined,
  };
}

/**
 * A disposable Postgres for the test suites: a container of its own, on a port of its own, with a throwaway password.
 * The only thing printed is the line that exports its URL, which is what a test run needs.
 */
export async function dbTest(argv: readonly string[], deps: DbDeps): Promise<number> {
  const { command } = parseArgs(argv);
  const action = command === "" ? "up" : command;
  const path = join(deps.layout.root, TEST_SECRETS);
  const test = testDatabase(deps.layout);
  const found = await deps.runtime.inspect(test.name);
  const owner = found?.labels["patrol.prefix"];
  // The disposable database is this installation's only when it carries the label of this installation: a homonym
  // without one, or with another's, is somebody else's, and nothing of it is stopped, removed or reused.
  if (found && (found.name !== test.name || owner !== test.owner))
    throw new Error(
      `${test.name} is not part of this installation: it does not carry patrol.prefix=${test.owner}; ` +
        "remove it, or choose another namespace or state directory",
    );
  if (action === "down") {
    if (found) {
      if (found.running) await deps.runtime.stop(test.name);
      await deps.runtime.remove(test.name);
    }
    // The removal is asynchronous: the port the container published is still bound when this returns, and the next
    // `up` — in the same job, seconds later — would find it taken. It is waited for, and a port that stays taken is
    // named here, where the removal is still the thing being reported.
    const released = await waitForPortRelease(test.port, deps);
    if (!released) {
      deps.say(
        `WARNING: 127.0.0.1:${test.port} is still held after ${test.name} was removed: stop whatever holds it, or set ` +
          "postgres.test_port in the configuration",
      );
      return 0;
    }
    deps.say("the disposable database is gone");
    return 0;
  }
  if (action !== "up") throw new Error(USAGE);
  const stored = readEnvFile(path).get("POSTGRES_PASSWORD");
  const secret = stored ?? crypto.randomUUID().replaceAll("-", "");
  if (!existsSync(path)) writePrivate(path, `POSTGRES_PASSWORD=${secret}\n`);
  if (found && !found.running) {
    // A container of this installation that is there and stopped is started again: recreating it would meet nothing but
    // the name it already holds. The port it publishes is checked first, with the same sentence a fresh start gets: a
    // container that cannot bind would otherwise fail in the engine's own words.
    const free = await waitForPortRelease(test.port, deps);
    if (!free)
      throw new Error(
        `127.0.0.1:${test.port} is held by something that is not ${test.name}: stop it, or set postgres.test_port in the configuration`,
      );
    await deps.runtime.start(test.name);
  }
  if (!found) {
    const free = await waitForPortRelease(test.port, deps);
    if (!free)
      throw new Error(
        `127.0.0.1:${test.port} is held by something that is not ${test.name}: stop it, or set postgres.test_port in the configuration`,
      );
    await deps.runtime.image(IMAGE);
    await deps.runtime.run({
      name: test.name,
      image: IMAGE,
      labels: { "patrol.prefix": test.owner },
      publish: [`127.0.0.1:${test.port}:5432`],
      envFile: path,
    });
  }
  deps.say(`export PATROL_TEST_POSTGRES_URL='${testUrl(deps.layout) ?? ""}'`);
  return 0;
}

/** The `db` commands as the real machine runs them. */
export async function dbMain(argv: readonly string[]): Promise<number> {
  const { runtime: choice, command, rest } = parseArgs(argv);
  const deps = {
    runtime: runtimeOf(choice, exec),
    layout: layout(homedir()),
    say: (line: string) => console.log(line),
  };
  if (command === "test") return dbTest(rest, deps);
  return dbCommand([command, ...rest], deps);
}

/** How long a port is waited for after a container goes: the engine releases it in a moment, and never in no time. */
const PORT_RELEASE_ATTEMPTS = 60;
const PORT_RELEASE_PAUSE_MS = 250;

/**
 * Waits for the port of the disposable database to be free, `true` when it is. A port that is taken by a container this
 * job already removed is a moment, not a state; a port that stays taken belongs to something else, and the caller names
 * it instead of starting a container that cannot bind.
 */
export async function waitForPortRelease(port: number, deps: Pick<DbDeps, "portInUse" | "sleep">): Promise<boolean> {
  const inUse = deps.portInUse ?? isPortInUse;
  const sleep = deps.sleep ?? ((ms: number) => Bun.sleep(ms));
  for (let attempt = 0; attempt < PORT_RELEASE_ATTEMPTS; attempt++) {
    if (!(await inUse(port))) return true;
    await sleep(PORT_RELEASE_PAUSE_MS);
  }
  return !(await inUse(port));
}

export function testUrl(layout: Layout): string | null {
  const secret = readEnvFile(join(layout.root, TEST_SECRETS)).get("POSTGRES_PASSWORD");
  return secret ? `postgres://postgres:${secret}@127.0.0.1:${testDatabase(layout).port}/postgres` : null;
}

if (import.meta.main) {
  try {
    process.exitCode = await dbMain(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 2;
  }
}
