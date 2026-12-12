import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testDatabase } from "../../../../contract/database/testing.ts";
import { createAuthRoutes } from "./auth-routes.ts";
import { openShellDb } from "./db.ts";
import { startShell } from "./server.ts";
import { addUser } from "./users.ts";

const tmp = mkdtempSync(join(tmpdir(), "shell-auth-"));
const fixture = await testDatabase();
const db = await openShellDb(fixture.url);
const password = crypto.randomUUID();
await addUser(db, { username: "operator", password, role: "operator" });
const auth = createAuthRoutes(db);
const app = startShell({
  port: 0,
  host: "127.0.0.1",
  trustedHosts: ["127.0.0.1"],
  patrolHome: tmp,
  modules: [],
  urls: {},
  getSession: auth.getSession,
  getCredential: () => null,
  auth,
});
const base = `http://127.0.0.1:${app.port}`;
const headers = { origin: base, "x-patrol-request": "1", "content-type": "application/json" };
const login = (username: string, secret: string, extra: Record<string, string> = {}) =>
  fetch(`${base}/auth/login`, {
    method: "POST",
    headers: { ...headers, ...extra },
    body: JSON.stringify({ username, password: secret }),
  });
afterAll(async () => {
  app.stop();
  await db.end();
  await fixture.drop();
  rmSync(tmp, { recursive: true, force: true });
});

test("login creates a secure session, me resolves it and logout invalidates it", async () => {
  const response = await login("operator", password);
  expect(response.status).toBe(204);
  const cookie = response.headers.get("set-cookie") ?? "";
  for (const flag of ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"]) expect(cookie).toContain(flag);
  const session = cookie.split(";")[0] ?? "";
  expect(await (await fetch(`${base}/auth/me`, { headers: { cookie: session } })).json()).toEqual({
    username: "operator",
    role: "operator",
  });
  const second = await login("operator", password, { cookie: session });
  expect(second.headers.get("set-cookie")?.split(";")[0]).not.toBe(session);
  expect(
    (await fetch(`${base}/auth/logout`, { method: "POST", headers: { ...headers, cookie: session } })).status,
  ).toBe(204);
  expect((await fetch(`${base}/auth/me`, { headers: { cookie: session } })).status).toBe(401);
});

test("wrong and unknown credentials are indistinguishable, with a limit on failures", async () => {
  const wrong = await login("operator", crypto.randomUUID());
  const unknown = await login("absent", crypto.randomUUID());
  expect(wrong.status).toBe(401);
  expect(unknown.status).toBe(401);
  expect(await wrong.json()).toEqual(await unknown.json());
  for (let n = 0; n < 4; n++) await login("absent", crypto.randomUUID());
  const blocked = await login("absent", crypto.randomUUID());
  expect(blocked.status).toBe(429);
  expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);
});

test("writes require the marker and a matching origin; reads do not", async () => {
  expect((await fetch(`${base}/auth/login`, { method: "POST", headers: { origin: base }, body: "{}" })).status).toBe(
    403,
  );
  expect(
    (await fetch(`${base}/auth/login`, { method: "POST", headers: { "x-patrol-request": "1" }, body: "{}" })).status,
  ).toBe(403);
  expect((await fetch(`${base}/unrecognized`, { method: "POST" })).status).toBe(403);
  expect((await login("operator", password, { origin: "https://attacker.example" })).status).toBe(403);
  expect((await fetch(`${base}/auth/me`)).status).toBe(401);
});

test("concurrent failures enforce the limit transactionally", async () => {
  for (let n = 0; n < 4; n++) expect((await login("concurrent", crypto.randomUUID())).status).toBe(401);
  const responses = await Promise.all([
    login("concurrent", crypto.randomUUID()),
    login("concurrent", crypto.randomUUID()),
  ]);
  expect(responses.map((response) => response.status).sort()).toEqual([401, 429]);
  expect((await login("concurrent", crypto.randomUUID())).status).toBe(429);
});
