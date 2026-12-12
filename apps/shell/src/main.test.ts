import { afterAll, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testDatabase } from "../../../contract/database/testing.ts";
import { defaultPaths, startFailure, startFromFiles } from "./main.ts";
import { openShellDb } from "./server/db.ts";
import { addUser } from "./server/users.ts";

const freePort = () => {
  const probe = Bun.serve({ port: 0, fetch: () => new Response() });
  const port = probe.port;
  probe.stop(true);
  return port;
};
const root = mkdtempSync(join(tmpdir(), "shell-main-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

test("default paths follow the layout of the spec", () => {
  expect(defaultPaths({ HOME: "/h" }, "/h")).toEqual({
    config: "/h/.config/patrol/shell.yaml",
    secrets: "/h/.config/patrol/shell-secrets.env",
    patrolHome: "/h/.patrol",
  });
  expect(defaultPaths({ XDG_CONFIG_HOME: "/c", XDG_STATE_HOME: "/s", PATROL_HOME: "/p" }, "/h")).toEqual({
    config: "/c/patrol/shell.yaml",
    secrets: "/c/patrol/shell-secrets.env",
    patrolHome: "/p",
  });
});

test("the service starts from its files and serves a login", async () => {
  const fixture = await testDatabase();
  const dir = join(root, "service");
  mkdirSync(join(dir, "home/installed"), { recursive: true });
  const paths = {
    config: join(dir, "shell.yaml"),
    secrets: join(dir, "shell-secrets.env"),
    patrolHome: join(dir, "home"),
  };
  writeFileSync(
    paths.config,
    `shell:\n  host: 127.0.0.1\n  port: ${freePort()}\n  trusted_hosts: [127.0.0.1]\nmodules:\n  omnipatrol: { url: http://127.0.0.1:1 }\n`,
  );
  writeFileSync(paths.secrets, `PATROL_SHELL_OMNIPATROL_READ_TOKEN=${crypto.randomUUID()}\n`);
  chmodSync(paths.secrets, 0o600);
  const password = crypto.randomUUID();
  const db = await openShellDb(fixture.url);
  await addUser(db, { username: "viewer", password, role: "viewer" });
  await db.end();
  const modulesDir = join(dir, "modules");
  mkdirSync(modulesDir);
  writeFileSync(
    join(modulesDir, "sample.ts"),
    "export default {id:'sample', backend:'omnipatrol', prefix:'/api/sample', routes:[]}",
  );
  const app = await startFromFiles(paths, {
    modulesDir,
    readSecrets: () => ({
      PATROL_SHELL_DATABASE_URL: fixture.url,
      PATROL_SHELL_OMNIPATROL_READ_TOKEN: crypto.randomUUID(),
    }),
  });
  try {
    const base = `http://127.0.0.1:${app.port}`;
    expect((await fetch(`${base}/api/modules`)).status).toBe(401);
    const login = await fetch(`${base}/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-patrol-request": "1", origin: base },
      body: JSON.stringify({ username: "viewer", password }),
    });
    expect(login.status).toBe(204);
    const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const listed = await fetch(`${base}/api/modules`, { headers: { cookie } });
    expect(listed.status).toBe(200);
    expect(await listed.json()).toEqual({
      modules: [{ id: "omnipatrol", installed: false, healthy: false, version: null, reason: "not-installed" }],
    });
  } finally {
    await app.stop();
    await fixture.drop();
  }
});

test("a secret file that is not private stops the service before it listens", async () => {
  const dir = join(root, "loose");
  mkdirSync(dir, { recursive: true });
  const paths = { config: join(dir, "shell.yaml"), secrets: join(dir, "s.env"), patrolHome: dir };
  writeFileSync(
    paths.config,
    `shell:\n  host: 127.0.0.1\n  port: ${freePort()}\n  trusted_hosts: [127.0.0.1]\nmodules: {}\n`,
  );
  writeFileSync(paths.secrets, "PATROL_SHELL_TRACEPATROL_READ_TOKEN=x\n");
  chmodSync(paths.secrets, 0o644);
  await expect(startFromFiles(paths)).rejects.toThrow("0600");
});

test("a failed start says the kind and the code of the error, never its message", () => {
  const refused = Object.assign(new Error("connect ECONNREFUSED postgres://patrol:hunter2@127.0.0.1:5432/shell"), {
    code: "ECONNREFUSED",
  });
  const said = startFailure(refused);
  expect(said).toMatch(/^Shell service could not start \(Error ECONNREFUSED at main\.test\.ts:\d+\)$/);
  expect(said).not.toContain("hunter2");
  expect(said).not.toContain("127.0.0.1");
  expect(startFailure(new Error("no code"))).toMatch(/^Shell service could not start \(Error at main\.test\.ts:\d+\)$/);
  expect(startFailure(Object.assign(new Error("x"), { code: "has spaces and a secret", stack: "Error: x" }))).toBe(
    "Shell service could not start (Error)",
  );
  // The location of a wrapped cause travels with it, and only in the shape of a file and a line.
  expect(startFailure(Object.assign(new Error("w"), { where: "db.ts:12" }))).toContain("at db.ts:12");
  expect(startFailure(Object.assign(new Error("w"), { where: "hunter2 and more", stack: "Error: w" }))).toBe(
    "Shell service could not start (Error)",
  );
  expect(startFailure("a string")).toBe("Shell service could not start");
});
