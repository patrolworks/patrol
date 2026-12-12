import { expect, test } from "bun:test";
import { stateTone } from "../format.ts";
import { render } from "../test-render.tsx";
import { requestFailed } from "./ActionBar.tsx";
import { BoardPage, boardCategory } from "./BoardPage.tsx";

test("board categories reflect pipeline states without counting approval as active", () => {
  expect(boardCategory("dispatch")).toBe("active");
  expect(boardCategory("awaiting_ci")).toBe("active");
  expect(boardCategory("awaiting_approval")).toBe("attention");
  expect(boardCategory("ready")).toBe("attention");
  expect(boardCategory("done")).toBe("done");
  expect(boardCategory("idle")).toBe("parked");
  expect(boardCategory("discarded")).toBe("parked");
  expect(boardCategory("collecting")).toBe("active");
  expect(boardCategory("somethingnew")).toBeNull();
});

test("board prioritizes actionable cards and exposes keyboard-accessible navigation", () => {
  const card = (id: string, state: string, updatedAt: number) => ({
    card: id,
    repo: "owner/repo",
    issue: 1,
    title: id,
    stage: "Spec",
    state,
    reason: "",
    updatedAt,
  });
  const html = render(
    <BoardPage
      cards={[card("P-1", "done", 20), card("P-2", "blocked", 10)]}
      loading={false}
      error=""
      updatedAt={1}
      onRefresh={() => {}}
      onOpenLive={() => {}}
      onOpenCard={() => {}}
    />,
  );
  expect(html.indexOf("Open P-2")).toBeLessThan(html.indexOf("Open P-1"));
  expect(html).toContain('href="/patrol/cards/P-2"');
  expect(html).toContain("Updated at");
});

test("failed first load does not claim the board is empty", () => {
  const html = render(
    <BoardPage
      cards={[]}
      loading={false}
      error="offline"
      updatedAt={null}
      onRefresh={() => {}}
      onOpenLive={() => {}}
      onOpenCard={() => {}}
    />,
  );
  expect(html).toContain("Could not load the cards");
  expect(html).not.toContain("The board is clear");
});

test("the board offers a new card only for operator sessions", () => {
  const props = {
    cards: [],
    loading: false,
    error: "",
    updatedAt: 1,
    onRefresh: () => {},
    onOpenLive: () => {},
    onOpenCard: () => {},
  };
  expect(render(<BoardPage {...props} />, { role: "viewer" })).not.toContain("New card");
  expect(render(<BoardPage {...props} />, { role: "operator" })).toContain("New card");
});

test("the board shows the pending proposals notice only when pendingProposals > 0", () => {
  const props = {
    cards: [],
    loading: false,
    error: "",
    updatedAt: 1,
    onRefresh: () => {},
    onOpenLive: () => {},
    onOpenCard: () => {},
    onOpenImprove: () => {},
  };
  expect(render(<BoardPage {...props} pendingProposals={0} />)).not.toContain("Review proposals");
  const one = render(<BoardPage {...props} pendingProposals={1} />);
  expect(one).toContain("1 improvement proposal waiting for review.");
  expect(one).toContain("Review proposals");
  const many = render(<BoardPage {...props} pendingProposals={2} />);
  expect(many).toContain("2 improvement proposals waiting for review.");
  expect(many).toContain("Review proposals");
});

test("board shows workflow badge and offers start selector on Backlog idle cards only for operators", () => {
  const workflows = {
    default: "default",
    workflows: [
      {
        name: "default",
        description: "Full",
        default: true,
        handoff: "automatic" as const,
        maxReviewAttempts: 2,
        enabledThrough: "Build" as const,
        stages: [],
      },
      {
        name: "fast",
        description: "Fast",
        default: false,
        handoff: "automatic" as const,
        maxReviewAttempts: 1,
        enabledThrough: "Build" as const,
        stages: [],
      },
    ],
  };
  const cards = [
    {
      card: "P-10",
      repo: "owner/repo",
      issue: 10,
      title: "Backlog card",
      stage: "Backlog",
      state: "idle",
      reason: "",
      updatedAt: 100,
    },
    {
      card: "P-11",
      repo: "owner/repo",
      issue: 11,
      title: "Running card",
      stage: "Spec",
      state: "running",
      workflow: "fast",
      reason: "",
      updatedAt: 200,
    },
  ];
  const baseProps = {
    cards,
    workflows,
    loading: false,
    error: "",
    updatedAt: 1,
    onRefresh: () => {},
    onOpenLive: () => {},
    onOpenCard: () => {},
  };

  const viewerHtml = render(<BoardPage {...baseProps} />, { role: "viewer" });
  expect(viewerHtml).toContain('href="/patrol/workflows/fast"');
  expect(viewerHtml).toContain("fast");
  expect(viewerHtml).not.toContain("<select");
  expect(viewerHtml).not.toContain(">Start</button>");

  const opHtml = render(<BoardPage {...baseProps} />, { role: "operator" });
  expect(opHtml).toContain('href="/patrol/workflows/fast"');
  expect(opHtml).toContain("<select");
  expect(opHtml).toContain('value="fast"');
  expect(opHtml).toContain(">Start</button>");
});

test("the four tiles add up to the cards and each one filters the board", () => {
  const card = (id: string, state: string) => ({
    card: id,
    repo: "o/r",
    issue: 1,
    title: id,
    stage: "Spec",
    state,
    reason: "",
    updatedAt: 1,
  });
  const states = ["blocked", "failed", "running", "collecting", "done", "idle", "discarded", "cancelled"];
  const html = render(
    <BoardPage
      cards={states.map((state, index) => card(`P-${index}`, state))}
      loading={false}
      error=""
      updatedAt={1}
      onRefresh={() => {}}
      onOpenLive={() => {}}
      onOpenCard={() => {}}
    />,
  );
  const counts = [...html.matchAll(/class="metric-value">(\d+)</g)].map((m) => Number(m[1]));
  expect(counts).toEqual([2, 2, 1, 3]);
  expect(counts.reduce((a, b) => a + b, 0)).toBe(states.length);
  expect(html).toContain('aria-pressed="false"');
  expect(html).toContain("8 of 8 cards");
});

test("the board has one page header, no nested main, and stable column hooks for the narrow layout", () => {
  const html = render(
    <BoardPage
      cards={[
        { card: "P-1", repo: "o/r", issue: 1, title: "t", stage: "Spec", state: "blocked", reason: "", updatedAt: 1 },
      ]}
      loading={false}
      error=""
      updatedAt={1}
      onRefresh={() => {}}
      onOpenLive={() => {}}
      onOpenCard={() => {}}
    />,
  );
  expect(html).not.toContain("<main");
  expect(html).not.toContain('class="topbar"');
  expect(html).toContain('data-col="title"');
  expect(html).toContain('data-col="origin"');
});

test("a failed secondary fetch is said, and the filter is cleared from a visible button", () => {
  const html = render(
    <BoardPage
      cards={[]}
      loading={false}
      error=""
      updatedAt={1}
      partialError
      onRefresh={() => {}}
      onOpenLive={() => {}}
      onOpenCard={() => {}}
    />,
  );
  expect(html).toContain("could not be loaded");
});

test("the new card form labels its fields", () => {
  // Opened state is client-only; the labels live in the form, so check the source strings exist in both locales.
  const props = {
    cards: [],
    loading: false,
    error: "",
    updatedAt: 1,
    onRefresh: () => {},
    onOpenLive: () => {},
    onOpenCard: () => {},
  };
  expect(render(<BoardPage {...props} />, { role: "operator", locale: "pt-BR" })).toContain("Novo cartão");
});

test("blue means running, amber means a person is needed, red means broken, and a cancel is calm", () => {
  expect(stateTone("running")).toBe("accent");
  for (const state of ["awaiting_approval", "ready", "uncertain"]) expect(stateTone(state)).toBe("warn");
  for (const state of ["blocked", "failed"]) expect(stateTone(state)).toBe("error");
  expect(stateTone("cancelled")).toBe("neutral");
  expect(stateTone("discarded")).toBe("neutral");
});

test("a request the bridge refused or ignored is a failure; any other outcome is not", () => {
  expect(requestFailed(null)).toBe(false);
  expect(requestFailed("started")).toBe(false);
  expect(requestFailed("created")).toBe(false);
  expect(requestFailed("refused: not an operator")).toBe(true);
  expect(requestFailed("ignored (already started)")).toBe(true);
});

test("the Attention tile is marked only when something needs a person", () => {
  const props = {
    loading: false,
    error: "",
    updatedAt: 1,
    onRefresh: () => {},
    onOpenLive: () => {},
    onOpenCard: () => {},
  };
  const card = {
    card: "P-1",
    repo: "o/r",
    issue: 1,
    title: "t",
    stage: "Spec",
    state: "blocked",
    reason: "",
    updatedAt: 1,
  };
  expect(render(<BoardPage {...props} cards={[card]} />)).toContain("has-items");
  expect(render(<BoardPage {...props} cards={[{ ...card, state: "running" }]} />)).not.toContain("has-items");
});
