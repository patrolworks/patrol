import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import trace from "./modules/trace.ts";
import { startShell } from "./server.ts";

const home = mkdtempSync(join(tmpdir(), "trace-shell-"));
mkdirSync(join(home, "installed"));
writeFileSync(join(home, "installed/tracepatrol.json"), JSON.stringify({ sha: "a".repeat(40) }));
const secret = crypto.randomUUID();
const requests: { path: string; headers: Headers; body: string }[] = [];
const upstream = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/v1/trends") await Bun.sleep(150);
    requests.push({ path, headers: request.headers, body: await request.text() });
    return Response.json({ ok: true });
  },
});
const app = startShell({
  port: 0,
  host: "127.0.0.1",
  trustedHosts: ["127.0.0.1"],
  patrolHome: home,
  modules: [trace],
  urls: { tracepatrol: `http://127.0.0.1:${upstream.port}` },
  timeoutMs: 50,
  getSession: () => ({ username: "viewer", role: "viewer" }),
  getCredential: () => secret,
});
const base = `http://127.0.0.1:${app.port}`;
afterAll(() => {
  app.stop();
  upstream.stop(true);
  rmSync(home, { recursive: true, force: true });
});

test("trace allows only its read routes for viewers and keeps encoded session IDs", async () => {
  for (const path of ["/scopes", "/scopes/demo/sessions", "/scopes/demo/sessions/a%2Fb", "/scopes/demo/metrics"]) {
    expect((await fetch(`${base}/api/trace${path}`)).status).toBe(200);
    expect(requests.at(-1)?.path).toBe(`/v1${path}`);
  }
  for (const path of ["compare", "tools", "facets", "sessions/search", "memories/list", "memories/recall"]) {
    const response = await fetch(`${base}/api/trace/${path}`, {
      method: "POST",
      headers: {
        origin: base,
        "x-patrol-request": "1",
        "content-type": "application/json",
        authorization: "Bearer browser",
        cookie: "browser=1",
        "x-custom": "discard",
      },
      body: "{}",
    });
    expect(response.status).toBe(200);
    const seen = requests.at(-1)!;
    expect(seen.path).toBe(`/v1/${path}`);
    expect(seen.body).toBe("{}");
    expect(seen.headers.get("content-type")).toBe("application/json");
    expect(seen.headers.get("authorization")).toBe(`Bearer ${secret}`);
    expect(seen.headers.get("cookie")).toBeNull();
    expect(seen.headers.get("x-custom")).toBeNull();
  }
  expect((await fetch(`${base}/api/trace/mcp`)).status).toBe(404);
  expect((await fetch(`${base}/api/trace/scopes/a%2Fb/sessions`)).status).toBe(404);
  for (const method of ["PUT", "DELETE"])
    expect(
      (await fetch(`${base}/api/trace/scopes`, { method, headers: { origin: base, "x-patrol-request": "1" } })).status,
    ).toBe(405);
  expect(
    (await fetch(`${base}/api/trace/compare`, { method: "POST", headers: { origin: base }, body: "{}" })).status,
  ).toBe(403);
});

test("trace applies the gateway body limit and timeout", async () => {
  const headers = { origin: base, "x-patrol-request": "1" };
  const large = await fetch(`${base}/api/trace/compare`, {
    method: "POST",
    headers,
    body: "x".repeat(1024 * 1024 + 1),
  });
  expect(large.status).toBe(413);
  expect(await large.json()).toMatchObject({ error: { code: "body_too_large" } });
  const slow = await fetch(`${base}/api/trace/trends`, { method: "POST", headers, body: "{}" });
  expect(slow.status).toBe(504);
  expect(await slow.json()).toMatchObject({ error: { code: "module_timeout" } });
});

test("a decoded ? or # in a segment cannot cut the path and reach a route outside the allowlist", async () => {
  const before = requests.length;
  for (const path of [
    "/scopes/x%23/sessions",
    "/scopes/x%3Fa/sessions",
    "/scopes/x%23/metrics",
    "/scopes/x%3F/sessions/id",
  ]) {
    const response = await fetch(`${base}/api/trace${path}`);
    expect([path, response.status]).toEqual([path, 404]);
  }
  expect(requests.length).toBe(before);
});
