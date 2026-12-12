import { afterAll, afterEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import patrolBackend from "../../../server/modules/patrol.ts";
import { startShell } from "../../../server/server.ts";
import { AppView } from "../../app.tsx";
import { SessionContext } from "../../session.tsx";
import { fetchWorkflows, postCard, postCommand, postImprove } from "./api.ts";
import { BoardPage } from "./components/BoardPage.tsx";
import { CardDetailPage } from "./components/CardDetailPage.tsx";
import { ImprovePage } from "./components/ImprovePage.tsx";
import { LivePage } from "./components/LivePage.tsx";
import { WorkflowsPage } from "./components/WorkflowsPage.tsx";
import patrolArea from "./index.ts";
import { render } from "./test-render.tsx";
import type { CardView, ProposalView } from "./types.ts";

const originalFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = originalFetch;
});

test("patrol area mounts in AppView only when omnipatrol is installed and healthy", () => {
  const healthy = renderToStaticMarkup(
    <SessionContext.Provider value={{ username: "viewer", role: "viewer" }}>
      <AppView
        areas={[patrolArea]}
        modules={[{ id: "omnipatrol", installed: true, healthy: true, version: "1234567" }]}
        path="/"
        locale="en"
        onLogout={() => {}}
      />
    </SessionContext.Provider>,
  );
  // Home names the module once, with one way in; the entries of the module are the second band, on its own screens.
  expect(healthy).toContain('href="/patrol"');
  expect(healthy).toContain(">Open<");
  expect(healthy).not.toContain('href="/patrol/improve"');
  const onBoard = renderToStaticMarkup(
    <SessionContext.Provider value={{ username: "viewer", role: "viewer" }}>
      <AppView
        areas={[patrolArea]}
        modules={[{ id: "omnipatrol", installed: true, healthy: true, version: "1234567" }]}
        path="/patrol"
        locale="en"
        onLogout={() => {}}
      />
    </SessionContext.Provider>,
  );
  for (const path of ["/patrol/improve", "/patrol/workflows", "/patrol/live"])
    expect(onBoard).toContain(`href="${path}"`);
  expect(onBoard).toContain('aria-current="page"');

  const unhealthy = renderToStaticMarkup(
    <SessionContext.Provider value={{ username: "viewer", role: "viewer" }}>
      <AppView
        areas={[patrolArea]}
        modules={[{ id: "omnipatrol", installed: true, healthy: false, version: "1234567" }]}
        path="/patrol"
        locale="en"
        onLogout={() => {}}
      />
    </SessionContext.Provider>,
  );
  expect(unhealthy).not.toContain('href="/patrol"');
  expect(unhealthy).toContain("Module not installed");
});

test("viewer sees Board, Card, Live and Improve with zero write buttons, while operator sees all write controls", () => {
  const cardView: CardView = {
    summary: {
      card: "P-1",
      repo: "owner/repo",
      issue: 1,
      title: "Card one",
      stage: "Spec",
      state: "awaiting_approval",
      reason: "",
      updatedAt: 100,
    },
    stages: [
      { phase: "Spec", rounds: [] },
      { phase: "Plan", rounds: [] },
      { phase: "Build", rounds: [] },
    ],
    pr: null,
    deploy: { status: "none", message: "", sha: null, at: null },
  };
  const pending: ProposalView = {
    card: "P-2",
    repo: "owner/repo",
    title: "Proposal",
    body: "## Problem\nFix it",
    state: "idle",
    decision: "pending",
    decidedReason: null,
    runId: 1,
    issueUrl: null,
    createdAt: 1,
    updatedAt: 1,
  };
  const improveView = { repositories: ["owner/repo"], runs: [], proposals: [pending] };

  const viewerBoard = render(
    <BoardPage
      cards={[cardView.summary]}
      loading={false}
      error=""
      updatedAt={1}
      onRefresh={() => {}}
      onOpenLive={() => {}}
      onOpenCard={() => {}}
    />,
    { role: "viewer" },
  );
  const viewerCard = render(<CardDetailPage cardId="P-1" view={cardView} error="" onBack={() => {}} />, {
    role: "viewer",
  });
  const viewerLive = render(<LivePage onOpenCard={() => {}} />, { role: "viewer" });
  const viewerImprove = render(<ImprovePage initialView={improveView} onOpenCard={() => {}} />, { role: "viewer" });

  expect(viewerBoard).toContain("Card one");
  expect(viewerBoard).not.toContain("New card");
  expect(viewerCard).toContain("Card one");
  expect(viewerCard).not.toContain("Approve");
  expect(viewerLive).toContain("Live executions");
  expect(viewerImprove).toContain("Proposal");
  expect(viewerImprove).not.toContain(">Start</button>");
  expect(viewerImprove).not.toContain(">Discard</button>");
  expect(viewerImprove).not.toContain("Run improve");
  const viewerWorkflows = render(<WorkflowsPage data={null} loading={false} error="" onSelectWorkflow={() => {}} />, {
    role: "viewer",
  });
  expect(viewerWorkflows).toContain("Workflows");
  expect(viewerWorkflows).not.toContain(">Start</button>");

  const opBoard = render(
    <BoardPage
      cards={[cardView.summary]}
      loading={false}
      error=""
      updatedAt={1}
      onRefresh={() => {}}
      onOpenLive={() => {}}
      onOpenCard={() => {}}
    />,
    { role: "operator" },
  );
  const opCard = render(<CardDetailPage cardId="P-1" view={cardView} error="" onBack={() => {}} />, {
    role: "operator",
  });
  const opImprove = render(<ImprovePage initialView={improveView} onOpenCard={() => {}} />, { role: "operator" });

  expect(opBoard).toContain("New card");
  expect(opCard).toContain("Approve");
  expect(opImprove).toContain(">Start</button>");
  expect(opImprove).toContain(">Discard</button>");
  expect(opImprove).toContain("Run improve");
});

const home = mkdtempSync(join(tmpdir(), "shell-patrol-area-"));
mkdirSync(join(home, "installed"));
writeFileSync(join(home, "installed/omnipatrol.json"), JSON.stringify({ sha: "b".repeat(40) }));
const upstreamCalls: { method: string; path: string; body: string }[] = [];
const upstream = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/health") return new Response("ok");
    if (request.method === "GET" && url.pathname === "/api/v1/workflows") {
      return Response.json({
        default: "default",
        workflows: [
          {
            name: "default",
            description: "Default workflow",
            default: true,
            handoff: "automatic",
            maxReviewAttempts: 2,
            enabledThrough: "Build",
            stages: [],
          },
          {
            name: "fast",
            description: "Fast workflow",
            default: false,
            handoff: "automatic",
            maxReviewAttempts: 1,
            enabledThrough: "Build",
            stages: [],
          },
        ],
      });
    }
    upstreamCalls.push({ method: request.method, path: url.pathname, body: await request.text() });
    return Response.json({ requestId: 9 }, { status: 202 });
  },
});
const shell = startShell({
  port: 0,
  host: "127.0.0.1",
  trustedHosts: ["127.0.0.1"],
  patrolHome: home,
  modules: [patrolBackend],
  urls: { omnipatrol: `http://127.0.0.1:${upstream.port}` },
  getSession: (request) =>
    request.headers.get("x-test-role") === "operator" ? { username: "op", role: "operator" } : null,
  getCredential: () => "secret-token",
});
const base = `http://127.0.0.1:${shell.port}`;

afterAll(() => {
  shell.stop();
  upstream.stop(true);
  rmSync(home, { recursive: true, force: true });
});

test("operator actions route POST requests through the shell proxy", async () => {
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const raw = String(input);
    if (!raw.startsWith("/")) return originalFetch(input, init);
    const headers = new Headers(init?.headers);
    headers.set("x-test-role", "operator");
    headers.set("origin", base);
    return originalFetch(`${base}${raw}`, { ...init, headers });
  }) as unknown as typeof fetch;

  const wfView = await fetchWorkflows();
  expect(wfView.default).toBe("default");
  expect(wfView.workflows.map((w) => w.name)).toEqual(["default", "fast"]);

  await postCommand("P-1", "start", null);
  await postCommand("P-1", "start", "fast");
  await postCommand("P-2", "discard", "duplicate");
  await postCommand("P-3", "approve", null);
  await postCard("owner/repo", "New issue", "Body");
  await postImprove("owner/repo", "tests");

  expect(upstreamCalls).toEqual([
    { method: "POST", path: "/api/v1/cards/P-1/commands", body: JSON.stringify({ kind: "start", arg: null }) },
    { method: "POST", path: "/api/v1/cards/P-1/commands", body: JSON.stringify({ kind: "start", arg: "fast" }) },
    { method: "POST", path: "/api/v1/cards/P-2/commands", body: JSON.stringify({ kind: "discard", arg: "duplicate" }) },
    { method: "POST", path: "/api/v1/cards/P-3/commands", body: JSON.stringify({ kind: "approve", arg: null }) },
    {
      method: "POST",
      path: "/api/v1/cards",
      body: JSON.stringify({ repo: "owner/repo", title: "New issue", body: "Body" }),
    },
    { method: "POST", path: "/api/v1/improve", body: JSON.stringify({ repo: "owner/repo", focus: "tests" }) },
  ]);
});
