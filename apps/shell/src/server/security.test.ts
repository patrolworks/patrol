import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ModuleBackend } from "./registry.ts";
import { startShell } from "./server.ts";

test("the proxy respects roles and never reflects module credentials in errors", async () => {
  const dir = mkdtempSync(join(tmpdir(), "shell-proxy-"));
  mkdirSync(join(dir, "installed"));
  writeFileSync(join(dir, "installed/omnipatrol.json"), JSON.stringify({ sha: "a".repeat(40) }));
  const secret = crypto.randomUUID();
  const source = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: () =>
      Response.json(
        { error: { code: "bad_response", message: `failed: ${secret}` } },
        { status: 500, headers: { "set-cookie": `test=${secret}` } },
      ),
  });
  const backend: ModuleBackend = {
    id: "sample",
    backend: "omnipatrol",
    prefix: "/api/sample",
    routes: [
      { method: "POST", pattern: /^\/cards$/, role: "operator", credential: "operator", upstream: (path) => path },
    ],
  };
  const app = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: dir,
    modules: [backend],
    urls: { omnipatrol: `http://127.0.0.1:${source.port}` },
    getSession: (request) => ({
      username: "user",
      role: request.headers.get("x-test-role") === "operator" ? "operator" : "viewer",
    }),
    getCredential: () => secret,
  });
  try {
    const base = `http://127.0.0.1:${app.port}`;
    const headers = { origin: base, "x-patrol-request": "1" };
    expect((await fetch(`${base}/api/sample/cards`, { method: "POST", headers })).status).toBe(403);
    const response = await fetch(`${base}/api/sample/cards`, {
      method: "POST",
      headers: { ...headers, "x-test-role": "operator" },
    });
    expect(response.status).toBe(500);
    expect(JSON.stringify([...response.headers])).not.toContain(secret);
    expect(await response.text()).not.toContain(secret);
  } finally {
    app.stop();
    source.stop(true);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a database failure does not expose connection details", async () => {
  const secret = crypto.randomUUID();
  const gateway = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: tmpdir(),
    modules: [],
    urls: {},
    getSession: async () => {
      throw new Error(secret);
    },
    getCredential: () => null,
  });
  try {
    const response = await fetch(`http://127.0.0.1:${gateway.port}/api/modules`);
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain(secret);
  } finally {
    gateway.stop();
  }
});
