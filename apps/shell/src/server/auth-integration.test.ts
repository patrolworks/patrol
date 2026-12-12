import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testDatabase } from "../../../../contract/database/testing.ts";
import { createAuthRoutes } from "./auth-routes.ts";
import { openShellDb } from "./db.ts";
import type { ModuleBackend } from "./registry.ts";
import { credentialsOf, loadShellSecrets } from "./secrets.ts";
import { startShell } from "./server.ts";
import { addUser } from "./users.ts";

test("user login, authenticated module request and logout keep the module token server-side", async () => {
  const dir = mkdtempSync(join(tmpdir(), "shell-flow-"));
  const fixture = await testDatabase();
  const db = await openShellDb(fixture.url);
  const password = crypto.randomUUID();
  const secret = crypto.randomUUID();
  const otherSecret = crypto.randomUUID();
  await addUser(db, { username: "operator", password, role: "operator" });
  mkdirSync(join(dir, "installed"));
  writeFileSync(join(dir, "installed/omnipatrol.json"), JSON.stringify({ sha: "a".repeat(40) }));
  const secretFile = join(dir, "secrets.env");
  writeFileSync(
    secretFile,
    `PATROL_SHELL_OMNIPATROL_READ_TOKEN=${secret}\nPATROL_SHELL_TRACEPATROL_READ_TOKEN=${otherSecret}\n`,
    { mode: 0o600 },
  );
  const source = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (request) => {
      expect(request.headers.get("authorization")).toBe(`Bearer ${secret}`);
      return Response.json(
        { ok: true, reflected: secret, other: otherSecret },
        { headers: { "set-cookie": `example=${secret}`, "cache-control": secret } },
      );
    },
  });
  const module: ModuleBackend = {
    id: "sample",
    backend: "omnipatrol",
    prefix: "/api/sample",
    routes: [{ method: "GET", pattern: /^\/cards$/, role: "viewer", credential: "read", upstream: (path) => path }],
  };
  const auth = createAuthRoutes(db);
  const app = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: dir,
    modules: [module],
    urls: { omnipatrol: `http://127.0.0.1:${source.port}` },
    auth,
    getSession: auth.getSession,
    getCredential: credentialsOf(loadShellSecrets(secretFile)),
  });
  try {
    const base = `http://127.0.0.1:${app.port}`;
    const headers = { origin: base, "x-patrol-request": "1", "content-type": "application/json" };
    const login = await fetch(`${base}/auth/login`, {
      method: "POST",
      headers,
      body: JSON.stringify({ username: "operator", password }),
    });
    expect(login.status).toBe(204);
    const cookie = login.headers.get("set-cookie")?.split(";")[0] ?? "";
    expect(JSON.stringify([...login.headers])).not.toContain(secret);
    const me = await fetch(`${base}/auth/me`, { headers: { cookie } });
    expect(await me.json()).toEqual({ username: "operator", role: "operator" });
    const result = await fetch(`${base}/api/sample/cards`, { headers: { cookie } });
    expect(result.status).toBe(200);
    expect(JSON.stringify([...result.headers])).not.toContain(secret);
    const body = await result.text();
    expect(body).not.toContain(secret);
    expect(body).not.toContain(otherSecret);
    const logout = await fetch(`${base}/auth/logout`, { method: "POST", headers: { ...headers, cookie } });
    expect(logout.status).toBe(204);
    expect(JSON.stringify([...logout.headers])).not.toContain(secret);
    expect((await fetch(`${base}/api/sample/cards`, { headers: { cookie } })).status).toBe(401);
  } finally {
    app.stop();
    source.stop(true);
    await db.end();
    await fixture.drop();
    rmSync(dir, { recursive: true, force: true });
  }
});
