/**
 * The databases the installation needs before any module runs: the shared Postgres, and the database of the shell itself.
 * A module's database is provisioned when the module is installed, never here.
 */

import { knownForms, REDACTED } from "../contract/redact/redact.ts";
import { type RuntimeChoice, runtimeOf } from "../contract/runtime/index.ts";
import { type DbDeps, dbTest, testDatabase, testUrl } from "./db.ts";
import type { MachineDeps } from "./machine.ts";
import type { Module } from "./plan.ts";
import { postgres, READY_PROBE, waitUntilReady } from "./postgres.ts";

/** The database the shell owns. Every other module is provisioned by its own install. */
export const SHELL_DATABASE: Module = "patrol";

export type DatabaseDeps = MachineDeps & { runtime?: RuntimeChoice };

/**
 * Starts the shared Postgres (idempotent: an existing container and its superuser password are kept) and provisions the
 * shell's database. Returns the component so a caller that prints can say what happened.
 */
export async function installDatabases(deps: DatabaseDeps): Promise<{ provisioned: "created" | "kept" }> {
  const exec = deps.exec;
  // The port hands a readonly argv; the machine's executor takes the array it will run. A statement reaches `psql`
  // through the port's own `stdin`, which the machine's executor does not know: the postgres component runs `psql`
  // inside the container, so nothing has to be piped from here.
  const runtime = runtimeOf(deps.runtime ?? "auto", (argv) => exec([...argv]), process.env, deps.platform);
  const component = postgres({
    runtime,
    layout: deps.layout,
    ...(deps.portInUse ? { portInUse: deps.portInUse } : {}),
  });
  await component.install();
  return { provisioned: await component.provision(SHELL_DATABASE) };
}

export async function provisionModule(deps: DatabaseDeps, id: Module): Promise<void> {
  const runtime = runtimeOf(deps.runtime ?? "auto", (argv) => deps.exec([...argv]), process.env, deps.platform);
  await postgres({ runtime, layout: deps.layout }).provision(id);
}

/** A custom-format dump of the module's database in the backups folder; the path is returned. */
export async function backupModule(deps: DatabaseDeps, id: Module): Promise<string> {
  const runtime = runtimeOf(deps.runtime ?? "auto", (argv) => deps.exec([...argv]), process.env, deps.platform);
  return postgres({ runtime, layout: deps.layout }).backup(id);
}

export async function purgeModule(deps: DatabaseDeps, id: Module): Promise<void> {
  const runtime = runtimeOf(deps.runtime ?? "auto", (argv) => deps.exec([...argv]), process.env, deps.platform);
  await postgres({ runtime, layout: deps.layout }).purge(id);
}

/**
 * A value the program knows is a secret: every form of it (raw, JSON-escaped, URL-encoded, base64) goes, including the
 * password inside a URL. `knownForms` is used directly, with no minimum length, because the test database password can
 * be shorter than the six characters `maskKnown` requires and today every length is masked.
 */
export const scrubSecret = (text: string, url: string): string => {
  const values: string[] = [url];
  try {
    const { password } = new URL(url);
    if (password) {
      values.push(password);
      try {
        const decoded = decodeURIComponent(password);
        if (decoded !== password) values.push(decoded);
      } catch {
        // A percent escape that cannot be decoded is still a form of the encoded password above.
      }
    }
  } catch {
    // A malformed URL is still masked as it came; no password is known to add.
  }
  let clean = text;
  for (const value of values)
    for (const form of knownForms(value).sort((a, b) => b.length - a.length)) clean = clean.split(form).join(REDACTED);
  return clean;
};

/** Start `patrol-db-test`, wait until it accepts connections, pass its URL to `work`, and always remove it. */
export async function withTestDatabase<T>(deps: DatabaseDeps, work: (url: string) => Promise<T>): Promise<T> {
  const runtime = runtimeOf(deps.runtime ?? "auto", (argv) => deps.exec([...argv]), process.env, deps.platform);
  // The caller's own port probe and pause travel with the command: a test that answers "false" for every port must not be
  // quietly replaced by the host's real probe, or a machine with something on the default test port makes it wait and fail.
  const silent: DbDeps = {
    runtime,
    layout: deps.layout,
    say: () => {},
    ...(deps.portInUse ? { portInUse: deps.portInUse } : {}),
    ...(deps.sleep ? { sleep: deps.sleep } : {}),
  };
  await dbTest(["up"], silent);
  const url = testUrl(deps.layout);
  const container = testDatabase(deps.layout).name;
  let outcome: { ok: true; value: T } | { ok: false; error: unknown };
  try {
    if (!url) throw new Error("Disposable test database URL is missing");
    // The same trap as the shared Postgres: a fresh volume is initialized behind a temporary server that answers on
    // its socket alone, so readiness is the TCP port answering twice in a row.
    await waitUntilReady(container, async () => (await runtime.exec(container, READY_PROBE)).code === 0);
    outcome = { ok: true, value: await work(url) };
  } catch (error) {
    outcome = {
      ok: false,
      error: url && error instanceof Error ? new Error(scrubSecret(error.message, url)) : error,
    };
  }
  try {
    await dbTest(["down"], silent);
  } catch (cleanupError) {
    if (outcome.ok) throw cleanupError;
  }
  if (!outcome.ok) throw outcome.error;
  return outcome.value;
}
