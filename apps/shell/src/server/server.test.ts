import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ModuleBackend } from "./registry.ts";
import { startShell } from "./server.ts";

const home = mkdtempSync(join(tmpdir(), "shell-gateway-"));
mkdirSync(join(home, "installed"));
writeFileSync(join(home, "installed/omnipatrol.json"), JSON.stringify({ sha: "a".repeat(40) }));
let received: { headers: Headers; path: string } | null = null;
const serviceToken = crypto.randomUUID();
const upstream = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/health") return new Response("ok");
    received = { headers: request.headers, path: url.pathname };
    return Response.json({ ok: true });
  },
});
const backend: ModuleBackend = {
  id: "sample",
  backend: "omnipatrol",
  prefix: "/api/sample",
  routes: [
    { method: "GET", pattern: /^\/cards$/, role: "viewer", credential: "read", upstream: (path) => `/v1${path}` },
  ],
};
const app = startShell({
  port: 0,
  host: "127.0.0.1",
  trustedHosts: ["127.0.0.1"],
  patrolHome: home,
  modules: [backend],
  urls: { omnipatrol: `http://127.0.0.1:${upstream.port}` },
  getSession: (request) =>
    request.headers.get("x-test-session") === "yes" ? { username: "test", role: "viewer" } : null,
  getCredential: () => serviceToken,
});
const base = `http://127.0.0.1:${app.port}`;
const session = { "x-test-session": "yes" };
afterAll(() => {
  app.stop();
  upstream.stop(true);
  rmSync(home, { recursive: true, force: true });
});

test("module listing requires a session", async () => {
  expect((await fetch(`${base}/api/modules`)).status).toBe(401);
  expect((await fetch(`${base}/api/sample/cards`)).status).toBe(401);
  expect((await fetch(`${base}/api/modules`, { headers: session })).status).toBe(200);
});
test("reports an uninstalled module and an unavailable backend", async () => {
  const empty = mkdtempSync(join(tmpdir(), "shell-empty-"));
  const absent = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: empty,
    modules: [backend],
    urls: { omnipatrol: `http://127.0.0.1:${upstream.port}` },
    getSession: () => ({ username: "test", role: "viewer" }),
    getCredential: () => serviceToken,
  });
  const offline = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: home,
    modules: [backend],
    urls: { omnipatrol: "http://127.0.0.1:1" },
    getSession: () => ({ username: "test", role: "viewer" }),
    getCredential: () => serviceToken,
  });
  try {
    const missing = await fetch(`http://127.0.0.1:${absent.port}/api/sample/cards`);
    expect(missing.status).toBe(404);
    expect(await missing.json()).toMatchObject({ error: { code: "module_not_installed" } });
    const unavailable = await fetch(`http://127.0.0.1:${offline.port}/api/sample/cards`);
    expect(unavailable.status).toBe(502);
    expect(await unavailable.json()).toMatchObject({ error: { code: "module_unavailable" } });
  } finally {
    absent.stop();
    offline.stop();
    rmSync(empty, { recursive: true, force: true });
  }
});
test("forwards only allowed headers and injects the service credential", async () => {
  const response = await fetch(`${base}/api/sample/cards`, {
    headers: {
      ...session,
      authorization: "Bearer browser",
      cookie: "session=browser",
      "x-forwarded-for": "attacker",
      "content-type": "application/json",
    },
  });
  expect(response.status).toBe(200);
  expect(received?.path).toBe("/v1/cards");
  expect(received?.headers.get("authorization")).toBe(`Bearer ${serviceToken}`);
  expect(received?.headers.get("cookie")).toBeNull();
  expect(received?.headers.get("x-forwarded-for")).toBeNull();
});
test("denies unknown routes, wrong methods, and encoded path separators", async () => {
  expect((await fetch(`${base}/api/sample/nope`, { headers: session })).status).toBe(404);
  expect(
    (
      await fetch(`${base}/api/sample/cards`, {
        method: "POST",
        headers: { ...session, origin: base, "x-patrol-request": "1" },
      })
    ).status,
  ).toBe(405);
  expect((await fetch(`${base}/api/sample/cards%2fextra`, { headers: session })).status).toBe(404);
  expect((await fetch(`${base}/api/sample/%2e%2e/cards`, { headers: session })).status).toBe(404);
});

test("serves the SPA and theme with CSP, frame protection, and trusted hosts", async () => {
  const web = mkdtempSync(join(tmpdir(), "shell-web-"));
  writeFileSync(join(web, "index.html"), "<div>shell fixture</div>");
  writeFileSync(join(web, "theme-init.js"), "fixture");
  const local = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: home,
    webRoot: web,
    themeFile: join(web, "theme-init.js"),
    modules: [],
    urls: {},
    getSession: () => null,
    getCredential: () => null,
  });
  try {
    const host = `http://127.0.0.1:${local.port}`;
    // A path the client does not know is still the shell's: it serves the index and the client shows its own 404.
    for (const path of ["/", "/login", "/patrol/cards", "/trace/sessions", "/context/repos", "/settings"]) {
      const response = await fetch(`${host}${path}`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-security-policy")).toContain("default-src 'self'");
      expect(response.headers.get("x-frame-options")).toBe("DENY");
    }
    expect((await fetch(`${host}/theme-init.js`)).headers.get("cache-control")).toBe("no-cache");
    expect((await fetch(`${host}/`, { headers: { host: "evil.example" } })).status).toBe(421);
  } finally {
    local.stop();
    rmSync(web, { recursive: true, force: true });
  }
});

test("a credential the module rejects is a gateway error, never the browser's own 401 or 403", async () => {
  const rejecting = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: (request) =>
      new URL(request.url).pathname === "/health"
        ? new Response("ok")
        : new Response("no", { status: request.headers.get("x-case") === "forbidden" ? 403 : 401 }),
  });
  const gateway = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: home,
    modules: [backend],
    urls: { omnipatrol: `http://127.0.0.1:${rejecting.port}` },
    getSession: () => ({ username: "test", role: "viewer" }),
    getCredential: () => serviceToken,
  });
  try {
    for (const status of [401, 403]) {
      const response = await fetch(`http://127.0.0.1:${gateway.port}/api/sample/cards`, {
        headers: { "x-case": status === 403 ? "forbidden" : "unauthorized" },
      });
      expect(response.status).toBe(502);
      expect(await response.json()).toMatchObject({ error: { code: "module_credential" } });
    }
  } finally {
    gateway.stop();
    rejecting.stop(true);
  }
});

test("only a few response headers of the module reach the browser", async () => {
  const noisy = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: (request) =>
      new URL(request.url).pathname === "/health"
        ? new Response("ok")
        : new Response("{}", {
            headers: {
              "content-type": "application/json",
              "set-cookie": "leak=1",
              "www-authenticate": "Bearer",
              "content-encoding": "identity",
              "x-internal": "yes",
              "cache-control": "no-store",
            },
          }),
  });
  const gateway = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: home,
    modules: [backend],
    urls: { omnipatrol: `http://127.0.0.1:${noisy.port}` },
    getSession: () => ({ username: "test", role: "viewer" }),
    getCredential: () => serviceToken,
  });
  try {
    const response = await fetch(`http://127.0.0.1:${gateway.port}/api/sample/cards`);
    expect(response.headers.get("content-type")).toBe("application/json");
    expect(response.headers.get("cache-control")).toBe("no-store");
    for (const name of ["set-cookie", "www-authenticate", "x-internal"]) expect(response.headers.get(name)).toBeNull();
  } finally {
    gateway.stop();
    noisy.stop(true);
  }
});

test("a slow module times out, but a streaming route is not cut by the timeout", async () => {
  const slow = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    idleTimeout: 30,
    fetch: async (request) => {
      const path = new URL(request.url).pathname;
      if (path === "/health") return new Response("ok");
      const stream = new ReadableStream({
        async start(controller) {
          await Bun.sleep(300);
          controller.enqueue(new TextEncoder().encode("data: late\n\n"));
          controller.close();
        },
      });
      return new Response(stream, { headers: { "content-type": "text/event-stream" } });
    },
  });
  const both: ModuleBackend = {
    ...backend,
    routes: [
      { method: "GET", pattern: /^\/slow$/, role: "viewer", credential: "read", upstream: (path) => path },
      {
        method: "GET",
        pattern: /^\/events$/,
        role: "viewer",
        credential: "read",
        upstream: (path) => path,
        stream: true,
      },
    ],
  };
  const gateway = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: home,
    modules: [both],
    timeoutMs: 100,
    urls: { omnipatrol: `http://127.0.0.1:${slow.port}` },
    getSession: () => ({ username: "test", role: "viewer" }),
    getCredential: () => serviceToken,
  });
  try {
    const timedOut = await fetch(`http://127.0.0.1:${gateway.port}/api/sample/slow`);
    expect(timedOut.status).toBe(504);
    expect(await timedOut.json()).toMatchObject({ error: { code: "module_timeout" } });
    const streamed = await fetch(`http://127.0.0.1:${gateway.port}/api/sample/events`);
    expect(streamed.status).toBe(200);
    expect(await streamed.text()).toBe("data: late\n\n");
  } finally {
    gateway.stop();
    slow.stop(true);
  }
});

test("a body over 1 MiB is refused before it is read", async () => {
  const sink = {
    ...backend,
    routes: [
      {
        method: "POST",
        pattern: /^\/cards$/,
        role: "viewer" as const,
        credential: "read" as const,
        upstream: (path: string) => path,
      },
    ],
  };
  const gateway = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: home,
    modules: [sink],
    urls: { omnipatrol: `http://127.0.0.1:${upstream.port}` },
    getSession: () => ({ username: "test", role: "viewer" }),
    getCredential: () => serviceToken,
  });
  try {
    const response = await fetch(`http://127.0.0.1:${gateway.port}/api/sample/cards`, {
      method: "POST",
      headers: { origin: `http://127.0.0.1:${gateway.port}`, "x-patrol-request": "1" },
      body: "x".repeat(1024 * 1024 + 1),
    });
    expect(response.status).toBe(413);
    expect(await response.json()).toMatchObject({ error: { code: "body_too_large" } });
  } finally {
    gateway.stop();
  }
});

test("only a route that declares encodedSlash may carry %2F, and the segment reaches the module still encoded", async () => {
  const seen: string[] = [];
  const module = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: (request) => {
      const url = new URL(request.url);
      if (url.pathname === "/health") return new Response("ok");
      seen.push(url.pathname);
      return Response.json({ ok: true });
    },
  });
  const slashy: ModuleBackend = {
    ...backend,
    routes: [
      {
        method: "GET",
        pattern: /^\/sessions\/[^/]+$/,
        role: "viewer",
        credential: "read",
        upstream: (path) => `/v1${path}`,
        encodedSlash: true,
      },
      {
        method: "GET",
        pattern: /^\/plain\/[^/]+$/,
        role: "viewer",
        credential: "read",
        upstream: (path) => `/v1${path}`,
      },
    ],
  };
  const gateway = startShell({
    port: 0,
    host: "127.0.0.1",
    trustedHosts: ["127.0.0.1"],
    patrolHome: home,
    modules: [slashy],
    urls: { omnipatrol: `http://127.0.0.1:${module.port}` },
    getSession: () => ({ username: "test", role: "viewer" }),
    getCredential: () => serviceToken,
  });
  const get = (path: string) => fetch(`http://127.0.0.1:${gateway.port}/api/sample${path}`);
  try {
    expect((await get("/sessions/a%2Fb%20c")).status).toBe(200);
    expect(seen).toEqual(["/v1/sessions/a%2Fb%20c"]);
    expect((await get("/sessions/plain-id")).status).toBe(200);
    expect((await get("/plain/a%2Fb")).status).toBe(404);
    for (const bad of [
      "/sessions/%2e%2e",
      "/sessions/a%2F..%2Fb",
      "/sessions/a%5Cb",
      "/sessions/a%00b",
      "/sessions/a%252Fb",
      "/sessions/a%2Fb/extra",
      "/sessions/",
    ]) {
      expect([bad, (await get(bad)).status]).toEqual([bad, 404]);
    }
    expect(seen).toEqual(["/v1/sessions/a%2Fb%20c", "/v1/sessions/plain-id"]);
  } finally {
    gateway.stop();
    module.stop(true);
  }
});
