/**
 * The shell contract as it actually behaves: every fixture is replayed against the real code of
 * `apps/shell/src/server` (the auth routes, the descriptors loaded from `modules/`, the gateway). Nothing here
 * re-specifies a shape; when a fixture and the code disagree, this test fails and one of them is wrong. The
 * version file is tied to the release matrix in `modules.json`.
 */
import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAuthRoutes } from "../../apps/shell/src/server/auth-routes.ts";
import { openShellDb } from "../../apps/shell/src/server/db.ts";
import { loadBackends, type ModuleBackend } from "../../apps/shell/src/server/registry.ts";
import { startShell } from "../../apps/shell/src/server/server.ts";
import { addUser } from "../../apps/shell/src/server/users.ts";
import { testDatabase } from "../database/testing.ts";

type Fixture = {
  exchange: string;
  request: {
    method: string;
    path: string;
    session?: string;
    csrf?: boolean;
    username?: string;
    password?: string;
    body?: unknown;
    cases?: string[];
    upstream?: { status: number; body: unknown };
  };
  response: {
    status: number;
    body?: unknown;
    setCookie?: { name: string; flags: string[]; valuePattern: string } | null;
  };
};

const dir = import.meta.dir;
const load = (name: string): Fixture => JSON.parse(readFileSync(join(dir, name), "utf8")) as Fixture;

const home = mkdtempSync(join(tmpdir(), "shell-contract-"));
mkdirSync(join(home, "installed"), { recursive: true });
writeFileSync(join(home, "installed/omnipatrol.json"), JSON.stringify({ sha: "a".repeat(40) }));
writeFileSync(join(home, "installed/tracepatrol.json"), JSON.stringify({ sha: "b".repeat(40) }));

/** The installed omnipatrol answers `/health` and refuses `GET /api/v1/cards`: the credential is bad for reads. */
const upstream = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  fetch: (request) => {
    const url = new URL(request.url);
    if (url.pathname === "/health") return new Response("ok");
    if (url.pathname === "/api/v1/cards" && request.method === "POST") return Response.json({ ok: true });
    return Response.json({ error: { code: "unauthorized", message: "no" } }, { status: 401 });
  },
});

const backends = await loadBackends(join(dir, "../../apps/shell/src/server/modules"));
const serviceToken = crypto.randomUUID();
const urls = { omnipatrol: `http://127.0.0.1:${upstream.port}` };
const getCredential = (backend: ModuleBackend["backend"], kind: "read" | "operator"): string | null =>
  kind === "read"
    ? backend === "omnipatrol"
      ? serviceToken
      : backend === "tracepatrol"
        ? "trace-read-secret"
        : null
    : backend === "omnipatrol"
      ? "operator-secret"
      : null;
const sessionHeader = (request: Request) =>
  request.headers.get("x-contract-session") ? { username: "ada", role: "viewer" as const } : null;

const gateway = startShell({
  port: 0,
  host: "127.0.0.1",
  trustedHosts: ["127.0.0.1"],
  patrolHome: home,
  modules: backends,
  urls,
  getSession: sessionHeader,
  getCredential,
});
const base = `http://127.0.0.1:${gateway.port}`;
const csrfHeaders = { origin: base, "x-patrol-request": "1" };

afterAll(() => {
  gateway.stop();
  upstream.stop(true);
  rmSync(home, { recursive: true, force: true });
});

test("the contract version is the one the release matrix carries", () => {
  const version = readFileSync(join(dir, "version"), "utf8").trim();
  expect(version).toBe("1");
  const matrix = JSON.parse(readFileSync(join(dir, "../../modules.json"), "utf8")) as {
    release: { contracts: Record<string, string> };
  };
  expect(matrix.release.contracts.shell).toBe(version);
});

test("the modules list matches the fixture: installed, unavailable and not installed", async () => {
  const fixture = load("modules-list.json");
  const response = await fetch(`${base}${fixture.request.path}`, { headers: { "x-contract-session": "viewer" } });
  expect(response.status).toBe(fixture.response.status);
  expect(await response.json()).toEqual(fixture.response.body);
});

test("a viewer writing on an operator route is 403 forbidden before any module is touched", async () => {
  const fixture = load("viewer-write-forbidden.json");
  const response = await fetch(`${base}${fixture.request.path}`, {
    method: fixture.request.method,
    headers: {
      ...csrfHeaders,
      "x-contract-session": fixture.request.session ?? "viewer",
      "content-type": "application/json",
    },
    body: JSON.stringify(fixture.request.body),
  });
  expect(response.status).toBe(fixture.response.status);
  expect(await response.json()).toEqual(fixture.response.body);
});

test("a module that rejects the service credential is 502 module_credential, never 401", async () => {
  const fixture = load("module-credential-error.json");
  const response = await fetch(`${base}${fixture.request.path}`, { headers: { "x-contract-session": "viewer" } });
  expect(response.status).toBe(fixture.response.status);
  expect(await response.json()).toEqual(fixture.response.body);
});

test("login answers the fixtures: a cookie on success, one indistinguishable denial on failure", async () => {
  const database = await testDatabase();
  const db = await openShellDb(database.url);
  const auth = createAuthRoutes(db);
  const password = crypto.randomUUID();
  await addUser(db, { username: "ada", password, role: "operator" });
  const shell = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: home,
    modules: backends,
    urls,
    auth,
    getSession: auth.getSession,
    getCredential,
  });
  try {
    const loginBase = `http://127.0.0.1:${shell.port}`;
    const headers = { origin: loginBase, "x-patrol-request": "1", "content-type": "application/json" };
    const ok = load("login-ok.json");
    if (!ok.response.setCookie) throw new Error("the login-ok fixture describes a cookie");
    const login = await fetch(`${loginBase}${ok.request.path}`, {
      method: "POST",
      headers,
      body: JSON.stringify({ username: ok.request.username, password }),
    });
    expect(login.status).toBe(ok.response.status);
    expect(await login.text()).toBe("");
    const [pair = "", ...flags] = (login.headers.get("set-cookie") ?? "").split(";").map((part) => part.trim());
    const name = `${ok.response.setCookie.name}=`;
    expect(pair.slice(0, name.length)).toBe(name);
    expect(new RegExp(ok.response.setCookie.valuePattern).test(pair.slice(name.length))).toBe(true);
    expect(flags).toEqual(ok.response.setCookie.flags);

    const denied = load("login-denied.json");
    const attempts: [number, string | null, unknown][] = [];
    for (const caseName of denied.request.cases ?? []) {
      const credentials = caseName.startsWith("wrong")
        ? { username: "ada", password: crypto.randomUUID() }
        : { username: "ada-missing", password: crypto.randomUUID() };
      const response = await fetch(`${loginBase}${denied.request.path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(credentials),
      });
      attempts.push([response.status, response.headers.get("set-cookie"), await response.json()]);
    }
    expect(attempts.length).toBe(2);
    for (const [status, cookie, body] of attempts) {
      expect(status).toBe(denied.response.status);
      expect(cookie).toBeNull();
      expect(body).toEqual(denied.response.body);
    }
    expect(attempts[0]).toEqual(attempts[1]);
  } finally {
    shell.stop();
    await db.end();
    await database.drop();
  }
});
