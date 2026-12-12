/**
 * `deploy.sh doctor`: one line per verification, `ok` or `FAIL` with the reason. The modules answer through their own
 * manifest commands, the shell through a login of a user the doctor creates and removes again.
 */
import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openShellDb } from "../apps/shell/src/server/db.ts";
import { listUsers } from "../apps/shell/src/server/users.ts";
import { testDatabase } from "../contract/database/testing.ts";
import type { ModuleManifest } from "../contract/module/manifest.ts";
import { doctor, shellDirectory, type UserDirectory, verificationUser } from "./doctor.ts";
import { fakeMachine, NEW } from "./support.ts";

const example = JSON.parse(readFileSync("contract/module/example.json", "utf8")) as ModuleManifest;

/** One installed module of the family, carrying the contract's example manifest under its own id. */
function installedModule(m: ReturnType<typeof fakeMachine>, id: string) {
  m.installed(id, NEW);
  const manifest: ModuleManifest = { ...example, id, config: `${id}.yaml` };
  writeFileSync(join(m.release(id, NEW), "patrol.module.json"), JSON.stringify(manifest));
  return manifest;
}

type Call = { url: string; cookie: string | null; body: string };

/** The shell's two answers: the login of the verification user, and the modules it serves. */
function shellApi(options: { login?: number; modules?: unknown } = {}) {
  const calls: Call[] = [];
  const send = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    calls.push({
      url: request.url,
      cookie: request.headers.get("cookie"),
      body: request.method === "POST" ? await request.text() : "",
    });
    if (url.pathname === "/auth/login") {
      const status = options.login ?? 204;
      if (status !== 204) return Response.json({ error: { code: "invalid_credentials" } }, { status });
      return new Response(null, {
        status,
        headers: { "set-cookie": "patrol_session=ZG9jdG9yLXNlc3Npb24tMDAwMDAwMDAwMDAwMA; HttpOnly; Secure" },
      });
    }
    if (url.pathname === "/api/modules") return Response.json(options.modules ?? { modules: [] });
    return new Response(null, { status: 404 });
  };
  return { calls, send };
}

/** A directory that only remembers what it was asked, so a test sees the user come and go. */
function directory() {
  const created: string[] = [];
  const removed: string[] = [];
  const users: UserDirectory = {
    async create(user) {
      created.push(user.username);
    },
    async remove(username) {
      removed.push(username);
    },
    async close() {},
  };
  return { created, removed, users };
}

const healthy = (id: string, ok: boolean) => ({ id, installed: true, healthy: ok, version: NEW.slice(0, 7) });

test("every installed module answers its health, its verify and its own doctor", async () => {
  const m = fakeMachine();
  m.installed("patrol", NEW);
  installedModule(m, "omnipatrol");
  const api = shellApi({ modules: { modules: [healthy("omnipatrol", true)] } });
  const seen = directory();
  const found = await doctor(m.deps, { probe: async () => true, fetchImpl: api.send, users: seen.users });
  expect(found.code).toBe(0);
  expect(found.lines).toEqual([
    "ok omnipatrol.health",
    "ok omnipatrol.verify",
    "ok omnipatrol.doctor",
    "ok shell.login",
    "ok shell.modules",
  ]);
  // Both commands ran in the module's own release, with the address the deploy gave it.
  const ran = m.calls.filter((call) => call.line.startsWith("sh -c bun run "));
  expect(ran.map((call) => call.line)).toEqual([
    "sh -c bun run verify (~/.patrol/current/omnipatrol)",
    "sh -c bun run doctor (~/.patrol/current/omnipatrol)",
  ]);
  expect(ran.every((call) => call.env.PATROL_OMNIPATROL_PORT === "3100")).toBe(true);
  // The login went to the shell's own address and the modules were asked with the session it gave.
  expect(api.calls.map((call) => call.url)).toEqual([
    "http://127.0.0.1:3210/auth/login",
    "http://127.0.0.1:3210/api/modules",
  ]);
  expect(api.calls[1]?.cookie).toContain("patrol_session=");
});

test("a check that fails is printed with its reason, and the doctor exits 1", async () => {
  const m = fakeMachine((called) =>
    called.startsWith("sh -c bun run verify") ? { code: 1, err: "the module said no" } : undefined,
  );
  m.installed("patrol", NEW);
  installedModule(m, "omnipatrol");
  const api = shellApi({ modules: { modules: [healthy("omnipatrol", false)] } });
  const seen = directory();
  const found = await doctor(m.deps, {
    probe: async (url) => !url.includes("3100"),
    fetchImpl: api.send,
    users: seen.users,
  });
  expect(found.code).toBe(1);
  expect(found.lines).toEqual([
    "FAIL omnipatrol.health: http://127.0.0.1:3100/health did not answer",
    "FAIL omnipatrol.verify: the module said no",
    "ok omnipatrol.doctor",
    "ok shell.login",
    "FAIL shell.modules: omnipatrol is not healthy",
  ]);
});

test("a module the shell does not serve is a failure of the shell's list", async () => {
  const m = fakeMachine();
  m.installed("patrol", NEW);
  installedModule(m, "omnipatrol");
  const api = shellApi({ modules: { modules: [] } });
  const found = await doctor(m.deps, { probe: async () => true, fetchImpl: api.send, users: directory().users });
  expect(found.code).toBe(1);
  expect(found.lines.at(-1)).toBe("FAIL shell.modules: omnipatrol is missing from the shell");
});

test("the verification user is created and removed again, whatever the doctor found", async () => {
  const m = fakeMachine(() => ({ code: 1, err: "nothing works" }));
  m.installed("patrol", NEW);
  installedModule(m, "omnipatrol");
  const api = shellApi({ login: 401 });
  const seen = directory();
  const found = await doctor(m.deps, { probe: async () => false, fetchImpl: api.send, users: seen.users });
  expect(found.code).toBe(1);
  expect(seen.created).toHaveLength(1);
  expect(seen.removed).toEqual(seen.created);
  expect(seen.created[0]).toMatch(/^doctor-[0-9a-f]{8}$/);
  // The password reaches the shell in the body of the login and nowhere else: not an argument, not a printed line.
  const password = JSON.parse(api.calls[0]?.body ?? "{}").password as string;
  expect(password.length).toBeGreaterThanOrEqual(32);
  expect(m.lines().join("\n")).not.toContain(password);
  expect(found.lines.join("\n")).not.toContain(password);
  expect(found.lines.join("\n")).not.toContain(seen.created[0] ?? "");
  // Without a session there is nothing to ask the modules with, and the login already said why.
  expect(found.lines.filter((entry) => entry.includes("shell."))).toEqual([
    "FAIL shell.login: the shell refused the login (401)",
  ]);
});

test("a shell that is not installed, or that answers nothing, is a failure of its own", async () => {
  const without = fakeMachine();
  const unseen = directory();
  const missing = await doctor(without.deps, {
    probe: async () => true,
    fetchImpl: shellApi().send,
    users: unseen.users,
  });
  expect(missing.code).toBe(1);
  expect(missing.lines).toEqual(["FAIL shell.login: the shell is not installed"]);
  expect(unseen.created).toEqual([]);

  const m = fakeMachine();
  m.installed("patrol", NEW);
  const seen = directory();
  const silent = await doctor(m.deps, {
    probe: async () => true,
    fetchImpl: async () => {
      throw new Error("connection refused");
    },
    users: seen.users,
  });
  expect(silent.code).toBe(1);
  expect(silent.lines).toEqual(["FAIL shell.login: the shell does not answer"]);
  expect(seen.removed).toEqual(seen.created);
});

test("the verification user really is created, and really is gone afterwards", async () => {
  const database = await testDatabase();
  const m = fakeMachine();
  m.installed("patrol", NEW);
  writeFileSync(join(m.at.configDir, "shell-secrets.env"), `PATROL_SHELL_DATABASE_URL=${database.url}\n`, {
    mode: 0o600,
  });
  const user = verificationUser();
  const db = await openShellDb(database.url);
  try {
    const seen = await shellDirectory(m.deps);
    if (!seen) throw new Error("the shell's user directory was not found");
    await seen.create(user);
    expect((await listUsers(db)).map((row) => row.username)).toContain(user.username);
    await seen.remove(user.username);
    await seen.close();
    expect((await listUsers(db)).map((row) => row.username)).not.toContain(user.username);
  } finally {
    await db.end();
    await database.drop();
  }
});

/**
 * `deploy.sh doctor` end to end, in a home of its own: the routing of the wrapper and of `main.ts` together, with
 * nothing of this machine's installation in reach.
 */
test("the declared command runs the doctor end to end", async () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-doctor-cli-"));
  try {
    const child = Bun.spawn(["bun", "deploy/main.ts", "doctor"], {
      cwd: join(import.meta.dir, ".."),
      env: { HOME: home, USER: "test", PATH: process.env.PATH ?? "/usr/bin:/bin" },
      stdout: "pipe",
      stderr: "pipe",
    });
    const [out, err] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text()]);
    expect(await child.exited).toBe(1);
    expect(err).toBe("");
    expect(out).toBe("FAIL shell.login: the shell is not installed\n");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
