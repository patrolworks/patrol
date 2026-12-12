import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import patrol from "./modules/patrol.ts";
import { loadBackends } from "./registry.ts";
import { startShell } from "./server.ts";

const home = mkdtempSync(join(tmpdir(), "shell-patrol-"));
mkdirSync(join(home, "installed"));
writeFileSync(join(home, "installed/omnipatrol.json"), JSON.stringify({ sha: "a".repeat(40) }));

const readToken = crypto.randomUUID();
const operatorToken = crypto.randomUUID();
let lastRequest: {
  method: string;
  path: string;
  auth: string | null;
  marker: string | null;
  contentType: string | null;
  body: string;
} | null = null;

const upstream = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/health") return new Response("ok");
    if (url.pathname === "/api/v1/live/stream") {
      return new Response(
        new ReadableStream({
          async start(controller) {
            controller.enqueue(new TextEncoder().encode("data: first\n\n"));
            await Bun.sleep(200);
            controller.enqueue(new TextEncoder().encode("data: second\n\n"));
            controller.close();
          },
        }),
        { headers: { "content-type": "text/event-stream", "cache-control": "no-cache" } },
      );
    }
    lastRequest = {
      method: request.method,
      path: url.pathname + url.search,
      auth: request.headers.get("authorization"),
      marker: request.headers.get("x-patrol-request"),
      contentType: request.headers.get("content-type"),
      body: await request.text(),
    };
    return Response.json({ ok: true });
  },
});

const app = startShell({
  port: 0,
  host: "127.0.0.1",
  trustedHosts: ["127.0.0.1"],
  patrolHome: home,
  modules: [patrol],
  urls: { omnipatrol: `http://127.0.0.1:${upstream.port}` },
  timeoutMs: 80,
  getSession: (request) => {
    const role = request.headers.get("x-test-role");
    return role === "viewer" || role === "operator" ? { username: "tester", role } : null;
  },
  getCredential: (_backend, kind) => (kind === "operator" ? operatorToken : readToken),
});

const base = `http://127.0.0.1:${app.port}`;
const viewer = { "x-test-role": "viewer" };
const operator = { "x-test-role": "operator", origin: base, "x-patrol-request": "1" };

afterAll(() => {
  app.stop();
  upstream.stop(true);
  rmSync(home, { recursive: true, force: true });
});

test("patrol allowlist forwards every viewer route with read credential and X-Patrol-Request", async () => {
  const cases: [string, string][] = [
    ["/api/patrol/cards", "/api/v1/cards"],
    ["/api/patrol/cards/P-12", "/api/v1/cards/P-12"],
    ["/api/patrol/cards/P-12/inputs/spec", "/api/v1/cards/P-12/inputs/spec"],
    ["/api/patrol/cards/P-12/pull-reviews", "/api/v1/cards/P-12/pull-reviews"],
    ["/api/patrol/executions/exec-1/events?after=5", "/api/v1/executions/exec-1/events?after=5"],
    ["/api/patrol/executions/exec-1/artifacts/spec", "/api/v1/executions/exec-1/artifacts/spec"],
    ["/api/patrol/executions/exec-1/artifacts/plan", "/api/v1/executions/exec-1/artifacts/plan"],
    ["/api/patrol/executions/exec-1/artifacts/build-report", "/api/v1/executions/exec-1/artifacts/build-report"],
    ["/api/patrol/executions/exec-1/artifacts/patch", "/api/v1/executions/exec-1/artifacts/patch"],
    ["/api/patrol/live", "/api/v1/live"],
    ["/api/patrol/improve", "/api/v1/improve"],
    ["/api/patrol/workflows", "/api/v1/workflows"],
    ["/api/patrol/requests/42", "/api/v1/requests/42"],
  ];

  for (const [incoming, expected] of cases) {
    const response = await fetch(`${base}${incoming}`, { headers: viewer });
    expect(response.status).toBe(200);
    expect(lastRequest?.method).toBe("GET");
    expect(lastRequest?.path).toBe(expected);
    expect(lastRequest?.auth).toBe(`Bearer ${readToken}`);
    expect(lastRequest?.marker).toBe("1");
  }
});

test("patrol allowlist forwards operator writes with body, content-type, and operator credential", async () => {
  const cases: [string, string, string][] = [
    ["/api/patrol/cards", "/api/v1/cards", JSON.stringify({ repo: "owner/repo", title: "T", body: "B" })],
    ["/api/patrol/cards/P-12/commands", "/api/v1/cards/P-12/commands", JSON.stringify({ kind: "start", arg: null })],
    ["/api/patrol/cards/P-12/commands", "/api/v1/cards/P-12/commands", JSON.stringify({ kind: "start", arg: "fast" })],
    ["/api/patrol/improve", "/api/v1/improve", JSON.stringify({ repo: "owner/repo", focus: "tests" })],
  ];

  for (const [incoming, expected, payload] of cases) {
    const response = await fetch(`${base}${incoming}`, {
      method: "POST",
      headers: { ...operator, "content-type": "application/json" },
      body: payload,
    });
    expect(response.status).toBe(200);
    expect(lastRequest?.method).toBe("POST");
    expect(lastRequest?.path).toBe(expected);
    expect(lastRequest?.auth).toBe(`Bearer ${operatorToken}`);
    expect(lastRequest?.marker).toBe("1");
    expect(lastRequest?.contentType).toBe("application/json");
    expect(lastRequest?.body).toBe(payload);
  }
});

test("patrol allowlist enforces roles, methods, and unknown subpaths", async () => {
  expect((await fetch(`${base}/api/patrol/cards/P-12/commands`, { method: "DELETE", headers: operator })).status).toBe(
    405,
  );
  expect((await fetch(`${base}/api/patrol/workflows`, { method: "POST", headers: operator })).status).toBe(405);
  expect((await fetch(`${base}/api/patrol/workflows`, { method: "DELETE", headers: operator })).status).toBe(405);
  expect((await fetch(`${base}/api/patrol/workflows/extra`, { headers: viewer })).status).toBe(404);
  expect(
    (
      await fetch(`${base}/api/patrol/cards/P-12/commands`, {
        method: "POST",
        headers: { ...viewer, origin: base, "x-patrol-request": "1", "content-type": "application/json" },
        body: JSON.stringify({ kind: "start", arg: null }),
      })
    ).status,
  ).toBe(403);
  expect((await fetch(`${base}/api/patrol/executions/exec-1/artifacts/unknown`, { headers: viewer })).status).toBe(404);
  expect((await fetch(`${base}/api/patrol/unknown`, { headers: viewer })).status).toBe(404);
});

test("live/stream delivers SSE events past the default proxy timeout", async () => {
  const response = await fetch(`${base}/api/patrol/live/stream`, { headers: viewer });
  expect(response.status).toBe(200);
  expect(response.headers.get("content-type")).toContain("text/event-stream");
  const text = await response.text();
  expect(text).toContain("data: first");
  expect(text).toContain("data: second");
});

test("loadBackends loads the patrol module descriptor", async () => {
  const backends = await loadBackends(join(import.meta.dir, "modules"));
  expect(backends.some((item) => item.id === "patrol" && item.backend === "omnipatrol")).toBe(true);
});

test("a request result is read by number only, and a decoded ? or # cannot cut a patrol path", async () => {
  expect((await fetch(`${base}/api/patrol/requests/abc`, { headers: viewer })).status).toBe(404);
  expect((await fetch(`${base}/api/patrol/requests/4/extra`, { headers: viewer })).status).toBe(404);
  const before = lastRequest;
  for (const path of [
    "/cards/P-1%23/pull-reviews",
    "/cards/P-1%3Fx/pull-reviews",
    "/executions/e%23/events",
    "/cards/x%23/inputs/spec",
    "/workflows%23",
    "/workflows%3F",
  ]) {
    expect([path, (await fetch(`${base}/api/patrol${path}`, { headers: viewer })).status]).toEqual([path, 404]);
  }
  expect(lastRequest).toBe(before);
});
