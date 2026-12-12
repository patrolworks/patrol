import { expect, test } from "bun:test";
import { type AlertEvent, mainAlert } from "./main-alert";

const base: AlertEvent = {
  repository: "patrolworks/patrol",
  workflow: "ci",
  conclusion: "failure",
  sha: "a".repeat(40),
  url: "https://github.com/patrolworks/patrol/actions/runs/42",
  date: "2026-12-09T12:00:00Z",
};

type Call = { method: string; url: string; body: Record<string, unknown> | null; authorization: string | null };
function fake(issues: unknown[] = [], labelExists = true) {
  const calls: Call[] = [];
  const fetchImpl: typeof fetch = Object.assign(
    async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({
        method,
        url,
        body: typeof init?.body === "string" ? JSON.parse(init.body) : null,
        authorization: new Headers(init?.headers).get("authorization"),
      });
      if (url.includes("/issues?")) return Response.json(issues);
      if (url.endsWith("/labels/ci-red")) return new Response(null, { status: labelExists ? 200 : 404 });
      return Response.json({});
    },
    { preconnect: fetch.preconnect },
  );
  return { calls, fetchImpl };
}
const issue = { number: 11, title: "CI red on main: ci" };

test("failure opens one issue and creates its label if needed", async () => {
  const api = fake([], false);
  await mainAlert(base, "private-token", api.fetchImpl);
  expect(api.calls.map((call) => call.method)).toEqual(["GET", "GET", "POST", "POST"]);
  expect(api.calls[2]?.body).toMatchObject({ name: "ci-red" });
  expect(api.calls[3]?.body).toMatchObject({ title: issue.title, labels: ["ci-red"] });
  expect(JSON.stringify(api.calls[3]?.body)).toContain(base.sha);
  expect(JSON.stringify(api.calls[3]?.body)).toContain(base.url);
  expect(JSON.stringify(api.calls[3]?.body)).toContain(base.date);
  expect(JSON.stringify(api.calls[3]?.body)).not.toContain("private-token");
});

test("failure comments on an existing matching issue", async () => {
  const api = fake([{ number: 12, title: "CI red on main: install-e2e" }, issue]);
  await mainAlert(base, "private-token", api.fetchImpl);
  expect(api.calls).toHaveLength(2);
  expect(api.calls[1]?.url).toEndWith("/issues/11/comments");
  expect(JSON.stringify(api.calls[1]?.body)).toContain(base.sha);
});

test("success comments and closes the matching issue", async () => {
  const api = fake([issue]);
  await mainAlert({ ...base, conclusion: "success" }, "private-token", api.fetchImpl);
  expect(api.calls.map((call) => call.method)).toEqual(["GET", "POST", "PATCH"]);
  expect(api.calls[1]?.body).toEqual({ body: `green again at ${base.sha}` });
  expect(api.calls[2]?.url).toEndWith("/issues/11");
  expect(api.calls[2]?.body).toEqual({ state: "closed" });
});

test("success without an open issue does nothing", async () => {
  const api = fake();
  await mainAlert({ ...base, conclusion: "success" }, "private-token", api.fetchImpl);
  expect(api.calls).toHaveLength(1);
});

test("cancelled and skipped runs never contact GitHub", async () => {
  for (const conclusion of ["cancelled", "skipped"]) {
    const api = fake();
    await mainAlert({ ...base, conclusion }, "private-token", api.fetchImpl);
    expect(api.calls).toHaveLength(0);
  }
});

test("GitHub API errors fail without exposing the token or response body", async () => {
  const fetchImpl: typeof fetch = Object.assign(async () => new Response("private-token", { status: 403 }), {
    preconnect: fetch.preconnect,
  });
  const failure: unknown = await mainAlert(base, "private-token", fetchImpl).catch((error: unknown) => error);
  expect(failure).toBeInstanceOf(Error);
  if (!(failure instanceof Error)) throw new Error("expected error");
  expect(failure.message).toContain("HTTP 403");
  expect(failure.message).not.toContain("private-token");
});

test("workflow subscribes to main and runs on a hosted Ubuntu", async () => {
  const text = await Bun.file(".github/workflows/main-alert.yml").text();
  expect(() => Bun.YAML.parse(text)).not.toThrow();
  expect(text).toContain("workflows: [ci, install-linux]");
  expect(text).toContain("types: [completed]");
  expect(text).toContain("branches: [main]");
  expect(text).toContain("runs-on: ubuntu-24.04");
  expect(text).not.toContain("self-hosted");
  expect(text).toContain("issues: write");
  expect(text).toContain("contents: read");
});
