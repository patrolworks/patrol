import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import context from "./modules/context.ts";
import { startShell } from "./server.ts";

function shell(options: { installed?: boolean; credential?: "ok" | "missing" | "wrong" } = {}) {
  const home = mkdtempSync(join(tmpdir(), "context-shell-"));
  if (options.installed !== false) {
    mkdirSync(join(home, "installed"));
    writeFileSync(join(home, "installed/contextpatrol.json"), JSON.stringify({ sha: "b".repeat(40) }));
  }
  const secret = crypto.randomUUID();
  const requests: { path: string; headers: Headers }[] = [];
  const upstream = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch(request) {
      requests.push({ path: new URL(request.url).pathname + new URL(request.url).search, headers: request.headers });
      return request.headers.get("authorization") === `Bearer ${secret}`
        ? new Response("body", { headers: { "content-type": "text/plain; charset=utf-8" } })
        : new Response(null, { status: 401 });
    },
  });
  const app = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: home,
    modules: [context],
    urls: { contextpatrol: `http://127.0.0.1:${upstream.port}` },
    timeoutMs: 50,
    getSession: () => ({ username: "viewer", role: "viewer" }),
    getCredential:
      options.credential === "missing"
        ? () => null
        : options.credential === "wrong"
          ? () => crypto.randomUUID()
          : () => secret,
  });
  return {
    base: `http://127.0.0.1:${app.port}`,
    secret,
    requests,
    stop() {
      app.stop();
      upstream.stop(true);
      rmSync(home, { recursive: true, force: true });
    },
  };
}

const started = [
  shell(),
  shell({ installed: false }),
  shell({ credential: "missing" }),
  shell({ credential: "wrong" }),
];
afterAll(() => {
  for (const item of started) item.stop();
});

const paths = [
  "/repositories",
  "/repositories/example/project/snapshots",
  "/repositories/example/project/snapshots/0123456789012345678901234567890123456789",
  "/repositories/example/project/snapshots/0123456789012345678901234567890123456789/documents?path=src/main.ts",
];

test("the context module forwards only its four read routes with the read credential", async () => {
  const shelled = started[0]!;
  for (const path of paths) {
    const response = await fetch(`${shelled.base}/api/context${path}`, {
      headers: { authorization: "Bearer browser", cookie: "browser=1" },
    });
    expect([path, response.status]).toEqual([path, 200]);
    expect(response.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    const seen = shelled.requests.at(-1)!;
    expect(seen.path).toBe(`/v1${path}`);
    expect(seen.headers.get("authorization")).toBe(`Bearer ${shelled.secret}`);
    expect(seen.headers.get("cookie")).toBeNull();
  }
  const paged = await fetch(`${shelled.base}/api/context/repositories/example/project/snapshots?limit=20&cursor=abc`);
  expect(paged.status).toBe(200);
  expect(shelled.requests.at(-1)?.path).toBe("/v1/repositories/example/project/snapshots?limit=20&cursor=abc");
});

test("the context module refuses anything outside its allowlist", async () => {
  const shelled = started[0]!;
  const before = shelled.requests.length;
  for (const path of [
    "/mcp",
    "/repositories/example/project",
    "/repositories/example/project/snapshots/0123456789012345678901234567890123456789/..",
    "/repositories/%2E%2E/snapshots",
    "/repositories/example%2Fproject/snapshots",
    "/repositories/x%23/snapshots",
    "/repositories/x%3F/snapshots",
    "/repositories/example/project/snapshots/x%23y",
  ]) {
    const response = await fetch(`${shelled.base}/api/context${path}`);
    expect([path, response.status]).toEqual([path, 404]);
  }
  expect(shelled.requests.length).toBe(before);
  for (const method of ["POST", "PUT", "DELETE"]) {
    const response = await fetch(`${shelled.base}/api/context/repositories`, {
      method,
      headers: { origin: shelled.base, "x-patrol-request": "1" },
    });
    expect([method, response.status]).toEqual([method, 405]);
  }
});

test("the context module reports a missing installation or credential", async () => {
  const missing = started[1]!;
  const response = await fetch(`${missing.base}/api/context/repositories`);
  expect(response.status).toBe(404);
  expect(await response.json()).toMatchObject({ error: { code: "module_not_installed" } });
  const uncredentialed = started[2]!;
  const denied = await fetch(`${uncredentialed.base}/api/context/repositories`);
  expect(denied.status).toBe(502);
  expect(await denied.json()).toMatchObject({ error: { code: "module_unavailable" } });
});

test("an upstream 401 becomes a module credential error for the browser", async () => {
  const denied = await fetch(`${started[3]!.base}/api/context/repositories`);
  expect(denied.status).toBe(502);
  expect(await denied.json()).toMatchObject({ error: { code: "module_credential" } });
});
