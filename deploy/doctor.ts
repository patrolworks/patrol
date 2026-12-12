#!/usr/bin/env bun
/**
 * `deploy.sh doctor`: the proof that an installation works, one line per verification. Every installed module answers
 * through its own health route and its own manifest commands; the shell answers to a login of a user this doctor
 * creates and removes again, and lists every module as healthy. Nothing here changes what is installed.
 */
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { openShellDb } from "../apps/shell/src/server/db.ts";
import { addUser } from "../apps/shell/src/server/users.ts";
import { MANIFEST_FILE, readManifest } from "../contract/module/manifest.ts";
import { parseConfig, readNamespace } from "./config.ts";
import { shellSecretsPath } from "./credentials.ts";
import { installedIds } from "./installed.ts";
import { installedPort, lifecycle, moduleEnv } from "./lifecycle.ts";
import { type MachineDeps, readInstalled } from "./machine.ts";
import { MODULES } from "./plan.ts";
import { readEnvFile } from "./postgres.ts";
import type { HealthProbe } from "./status.ts";

export type { HealthProbe };

export type VerificationUser = { username: string; password: string };

/** The shell's session cookie, named in `apps/shell/src/server/auth-routes.ts`. */
const SESSION_COOKIE = "patrol_session";
const REQUEST_TIMEOUT_MS = 10_000;
const SHELL_DATABASE_URL = "PATROL_SHELL_DATABASE_URL";

/** The user one doctor run logs in with: a name of its own, a password nobody chose, the role that can read only. */
export function verificationUser(): VerificationUser {
  return { username: `doctor-${randomBytes(4).toString("hex")}`, password: randomBytes(24).toString("hex") };
}

/** Where the shell's users live. The doctor creates one, logs in with it, and removes it again. */
export type UserDirectory = {
  create(user: VerificationUser): Promise<void>;
  remove(username: string): Promise<void>;
  close(): Promise<void>;
};

/**
 * The shell's own users through the shell's own code, so a doctor never writes a user the shell would not accept.
 * Null when this installation has no shell database to talk to.
 */
export async function shellDirectory(deps: MachineDeps): Promise<UserDirectory | null> {
  const url = readEnvFile(shellSecretsPath(deps.layout)).get(SHELL_DATABASE_URL);
  if (!url) return null;
  const db = await openShellDb(url);
  return {
    async create(user) {
      await addUser(db, { username: user.username, password: user.password, role: "viewer" });
    },
    async remove(username) {
      // Its sessions go with it by the schema's own cascade; its login attempts are the doctor's to clean.
      await db`delete from login_attempts where username = ${username}`;
      await db`delete from users where username = ${username}`;
    },
    async close() {
      await db.end();
    },
  };
}

export type DoctorOptions = { probe?: HealthProbe; fetchImpl?: Send; users?: UserDirectory | null };
export type DoctorRun = { lines: string[]; code: number };

/** One request to the shell. `fetch` is one, and so is a test's own answer. */
export type Send = (request: Request) => Promise<Response>;

async function defaultProbe(url: string): Promise<boolean> {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
    return response.ok;
  } catch {
    return false;
  }
}

/** The reason a command or a request failed: the last line of it, which is the one that names the cause. */
function reason(error: unknown): string {
  const text = error instanceof Error ? error.message : String(error);
  return (
    text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== "")
      .at(-1) ?? text
  );
}

const ok = (name: string): string => `ok ${name}`;
const fail = (name: string, detail: string): string => `FAIL ${name}: ${detail}`;

/** The `/api/modules` answer of the shell, read without a second schema of its own. */
function modulesOf(body: unknown): { id: string; installed: boolean; healthy: boolean }[] | null {
  if (body === null || typeof body !== "object") return null;
  const rows = (body as { modules?: unknown }).modules;
  if (!Array.isArray(rows)) return null;
  const found: { id: string; installed: boolean; healthy: boolean }[] = [];
  for (const row of rows) {
    if (row === null || typeof row !== "object") return null;
    const entry = row as Record<string, unknown>;
    if (typeof entry.id !== "string" || typeof entry.healthy !== "boolean") return null;
    found.push({ id: entry.id, installed: entry.installed === true, healthy: entry.healthy });
  }
  return found;
}

function sessionOf(response: Response): string | null {
  for (const cookie of response.headers.getSetCookie()) {
    const match = new RegExp(`^${SESSION_COOKIE}=([^;]+)$`).exec(cookie.split(";")[0]?.trim() ?? "");
    if (match?.[1]) return match[1];
  }
  return null;
}

/** Every verification of the installation, in the order the family states them, and the code they add up to. */
export async function doctor(deps: MachineDeps, options: DoctorOptions = {}): Promise<DoctorRun> {
  const at = deps.layout;
  const probe = options.probe ?? defaultProbe;
  const send = options.fetchImpl ?? fetch;
  const lines: string[] = [];

  const installed = installedIds(at);
  const known = MODULES.filter((id) => installed.includes(id) && id !== "patrol");
  const modules = [...known, ...installed.filter((id) => !MODULES.includes(id) && id !== "patrol").sort()];
  for (const id of modules) {
    const state = readInstalled(at.installed(id));
    const tree = at.current(id);
    if (!state || !existsSync(join(tree, MANIFEST_FILE))) {
      lines.push(fail(`${id}.health`, "the installed module has no readable manifest"));
      continue;
    }
    const manifest = readManifest(tree);
    const port = state.url ? installedPort(state.url) : manifest.listen.port;
    const health = state.url ? new URL(manifest.health.ready, state.url).toString() : null;
    lines.push(
      health !== null && (await probe(health))
        ? ok(`${id}.health`)
        : fail(`${id}.health`, `${health ?? "the module has no address"} did not answer`),
    );
    // The module's own proofs, run in its own release with the address the deploy gave it.
    for (const action of ["verify", "doctor"] as const) {
      if (manifest.lifecycle[action] === undefined) continue;
      try {
        await lifecycle(
          deps.exec,
          tree,
          manifest,
          action,
          port,
          readNamespace(deps.layout.config, deps.layout.home),
          moduleEnv(deps.layout, manifest, port),
        );
        lines.push(ok(`${id}.${action}`));
      } catch (error) {
        lines.push(fail(`${id}.${action}`, reason(error)));
      }
    }
  }

  await shellProof(deps, modules, lines, send, options.users);
  return { lines, code: lines.some((line) => line.startsWith("FAIL")) ? 1 : 0 };
}

/**
 * The shell proves the whole installation: a login that works end to end, with a user created for this run and gone
 * afterwards, and a list of modules in which every installed one is healthy.
 */
async function shellProof(
  deps: MachineDeps,
  modules: readonly string[],
  lines: string[],
  send: Send,
  given: UserDirectory | null | undefined,
): Promise<void> {
  const at = deps.layout;
  if (!readInstalled(at.installed("patrol"))) {
    lines.push(fail("shell.login", "the shell is not installed"));
    return;
  }
  const users = given === undefined ? await shellDirectory(deps) : given;
  if (!users) {
    lines.push(fail("shell.login", `the shell has no ${SHELL_DATABASE_URL} to create a verification user in`));
    return;
  }
  const port = parseConfig(readFileSync(at.config, "utf8"), at.home).patrol.shell.port;
  const base = `http://127.0.0.1:${port}`;
  const user = verificationUser();
  let session: string | null = null;
  try {
    await users.create(user);
    // The shell's own cross-site rules: it accepts a login only from an origin it trusts, which the deploy writes.
    const headers = {
      "content-type": "application/json",
      "x-patrol-request": "1",
      origin: base,
    };
    let login: Response | null = null;
    try {
      login = await send(
        new Request(`${base}/auth/login`, {
          method: "POST",
          headers,
          body: JSON.stringify(user),
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        }),
      );
    } catch {
      lines.push(fail("shell.login", "the shell does not answer"));
    }
    if (login === null) return;
    if (login.status !== 204) {
      lines.push(fail("shell.login", `the shell refused the login (${login.status})`));
      return;
    }
    session = sessionOf(login);
    lines.push(session === null ? fail("shell.login", "the shell gave no session") : ok("shell.login"));
    if (session === null) return;

    let answer: Response | null = null;
    try {
      answer = await send(
        new Request(`${base}/api/modules`, {
          headers: { cookie: `${SESSION_COOKIE}=${session}` },
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        }),
      );
    } catch {
      lines.push(fail("shell.modules", "the shell does not answer"));
    }
    if (answer === null) return;
    if (!answer.ok) {
      lines.push(fail("shell.modules", `the shell answered ${answer.status}`));
      return;
    }
    const served = modulesOf(await answer.json().catch(() => null));
    if (served === null) {
      lines.push(fail("shell.modules", "the shell answered no list of modules"));
      return;
    }
    const byId = new Map(served.map((entry) => [entry.id, entry]));
    const problems = modules.flatMap((id) => {
      const entry = byId.get(id);
      if (!entry) return [`${id} is missing from the shell`];
      if (!entry.installed) return [`${id} is not installed as the shell sees it`];
      return entry.healthy ? [] : [`${id} is not healthy`];
    });
    lines.push(problems.length === 0 ? ok("shell.modules") : fail("shell.modules", problems.join("; ")));
  } catch (error) {
    lines.push(fail("shell.login", reason(error)));
  } finally {
    // Created by this run, removed by this run: a failure above is no reason to leave an account behind.
    await users.remove(user.username).catch(() => {});
    await users.close().catch(() => {});
  }
}
