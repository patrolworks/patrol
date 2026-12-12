import { expect, test } from "bun:test";
import { typedContext } from "../compare.ts";
import { isActiveCardState } from "../screens.tsx";
import { render } from "../test-render.tsx";
import type { CardView, Round } from "../types.ts";
import { ArtifactComparePanel } from "./ArtifactComparePanel.tsx";
import { CandidateTable } from "./CandidateTable.tsx";
import { CardDetailPage, resolveInitialPhase } from "./CardDetailPage.tsx";
import { layout } from "./graph-layout.ts";
import { NodeInspector } from "./NodeInspector.tsx";

test("renders agent text as escaped text and distinguishes candidates", () => {
  const run = {
    executionId: "e",
    harness: "pi",
    model: "test",
    state: "accepted",
    attempt: 1,
    infraRetry: 0,
    startedAt: null,
    seconds: 42,
    tokens: 1200,
    costUsd: 0.05,
    reason: "",
    artifacts: [],
  };
  const first = {
    slot: "A",
    run,
    earlier: [],
    review: {
      ...run,
      summary: "<img src=x>",
      findings: [{ severity: "major" as const, category: "security", summary: "<script>bad</script>", location: null }],
      scores: [{ category: "security", score: 4, evidence: "<b>evidence</b>" }],
    },
    earlierReviews: [],
    total: 4,
    eligible: true,
    ineligibleReason: "",
    winner: true,
  };
  const round: Round = {
    generation: 1,
    attempt: 1,
    invalidated: null,
    verdict: { kind: "only", winner: "A", text: "A won" },
    candidates: [first],
  };
  const second = { ...first, slot: "B", winner: false, eligible: false, total: 1 };
  const html = render(<CandidateTable round={{ ...round, candidates: [...round.candidates, second] }} />);
  expect(html).toContain("winner");
  expect(html).toContain("eliminated");
  expect(html).toContain("42s");
  expect(html).toContain("1,200 tok");
  expect(html).toContain("$0.05");
  expect(html).toContain("&lt;img src=x&gt;");
  expect(html).toContain("&lt;script&gt;bad&lt;/script&gt;");
  expect(html).toContain("&lt;b&gt;evidence&lt;/b&gt;");

  const pending = render(
    <CandidateTable round={{ ...round, verdict: { kind: "pending", winner: null, text: "Waiting" } }} />,
  );
  expect(pending).not.toContain("<summary>4</summary>");
  expect(pending).not.toContain('<td class="mono">4</td>');
});

test("renders CardDetailPage pipeline workbench, varying recipe parameters, and trace link only when tracepatrol is active", () => {
  const view: CardView = {
    summary: {
      card: "P-5",
      repo: "owner/repo",
      issue: 1,
      title: "Sandbox support <script>",
      stage: "Spec",
      state: "running",
      reason: "",
      updatedAt: 100,
    },
    stages: [
      {
        phase: "Spec",
        rounds: [
          {
            generation: 1,
            attempt: 1,
            invalidated: null,
            verdict: { kind: "highest", winner: "A", text: "A won by the highest score: 95 against 80." },
            candidates: [
              {
                slot: "A",
                run: {
                  executionId: "e-a",
                  harness: "pi",
                  model: "kimi-k3.1-pro",
                  effort: "high",
                  profile: "agents/analyst",
                  profileHash: "abcd1234",
                  memoryUsed: true,
                  contextUsed: true,
                  inputs: [{ kind: "memory", id: "m-1", sha256: "h1" }],
                  state: "accepted",
                  attempt: 1,
                  infraRetry: 0,
                  startedAt: 10,
                  seconds: 30,
                  tokens: 900,
                  costUsd: 0.02,
                  reason: "",
                  artifacts: ["spec"],
                },
                earlier: [],
                review: null,
                earlierReviews: [],
                total: 95,
                eligible: true,
                ineligibleReason: "",
                winner: true,
              },
              {
                slot: "B",
                run: {
                  executionId: "e-b",
                  harness: "claude",
                  model: "sonnet-4",
                  effort: "high",
                  profile: "agents/analyst",
                  profileHash: "abcd1234",
                  memoryUsed: false,
                  contextUsed: false,
                  inputs: [],
                  state: "accepted",
                  attempt: 1,
                  infraRetry: 0,
                  startedAt: 10,
                  seconds: 40,
                  tokens: 1100,
                  costUsd: 0.04,
                  reason: "",
                  artifacts: ["spec"],
                },
                earlier: [],
                review: null,
                earlierReviews: [],
                total: 80,
                eligible: true,
                ineligibleReason: "",
                winner: false,
              },
            ],
          },
        ],
      },
      { phase: "Plan", rounds: [] },
      { phase: "Build", rounds: [] },
    ],
    pr: null,
    deploy: { status: "none", message: "", sha: null, at: null },
    traceUrl: "/trace/sessions/owner%2Frepo/sess-1",
  };
  const withoutTrace = render(<CardDetailPage cardId="P-5" view={view} error="" onBack={() => {}} />, {
    modules: [{ id: "omnipatrol", installed: true, healthy: true, version: "1234567" }],
  });
  expect(withoutTrace).toContain("Sandbox support &lt;script&gt;");
  expect(withoutTrace).toContain("Pipeline flow");
  expect(withoutTrace).toContain("Compare artifacts (diff)");
  expect(withoutTrace).toContain("varied");
  expect(withoutTrace).toContain("Winning path");
  expect(withoutTrace).toContain("Context");
  expect(withoutTrace).toContain("No context");
  expect(withoutTrace).toContain("Memory");
  expect(withoutTrace).not.toContain("/trace/sessions/owner%2Frepo/sess-1");

  const withTrace = render(<CardDetailPage cardId="P-5" view={view} error="" onBack={() => {}} />, {
    modules: [
      { id: "omnipatrol", installed: true, healthy: true, version: "1234567" },
      { id: "tracepatrol", installed: true, healthy: true, version: "abcdef1" },
    ],
  });
  expect(withTrace).toContain('href="/trace/sessions/owner%2Frepo/sess-1"');
});

test("context types read from inputs label the candidate table", () => {
  expect(typedContext({ inputs: [{ kind: "context", id: "c", sha256: "s" }] } as never)).toBe("codebase");
  expect(typedContext({ inputs: [{ kind: "repo", id: "r", sha256: "s" }] } as never)).toBe("Repository");
  expect(
    typedContext({
      inputs: [
        { kind: "memory", id: "m", sha256: "s" },
        { kind: "codebase", id: "c", sha256: "s" },
        { kind: "repo", id: "r", sha256: "s" },
      ],
    } as never),
  ).toBe("Memory + codebase + Repository");
  expect(typedContext({ inputs: [{ kind: "issue", id: "i", sha256: "s" }] } as never)).toBeNull();
});

test("NodeInspector preserves the selected historical round instead of always reading rounds.at(-1)", () => {
  const makeRun = (executionId: string, model: string, profile: string) => ({
    executionId,
    harness: "pi",
    model,
    effort: "high",
    profile,
    profileHash: "abcd1234",
    memoryUsed: false,
    contextUsed: true,
    inputs: [{ kind: "context", id: "a-context", sha256: "h" }],
    state: "accepted",
    attempt: 1,
    infraRetry: 0,
    startedAt: 10,
    seconds: 20,
    tokens: 500,
    costUsd: 0.01,
    reason: "",
    artifacts: ["plan"],
  });

  const olderRound: Round = {
    generation: 1,
    attempt: 1,
    invalidated: null,
    verdict: { kind: "none", winner: null, text: "No winner" },
    candidates: [
      {
        slot: "A",
        run: makeRun("e-old", "historical-model", "agents/historical-architect"),
        earlier: [],
        review: null,
        earlierReviews: [],
        total: 60,
        eligible: false,
        ineligibleReason: "blocking finding",
        winner: false,
      },
    ],
  };

  const latestRound: Round = {
    generation: 1,
    attempt: 2,
    invalidated: null,
    verdict: { kind: "only", winner: "A", text: "A won" },
    candidates: [
      {
        slot: "A",
        run: makeRun("e-new", "latest-model", "agents/latest-architect"),
        earlier: [],
        review: null,
        earlierReviews: [],
        total: 92,
        eligible: true,
        ineligibleReason: "",
        winner: true,
      },
    ],
  };

  const view: CardView = {
    summary: {
      card: "P-5",
      repo: "owner/repo",
      issue: 1,
      title: "Test",
      stage: "Plan",
      state: "running",
      reason: "",
      updatedAt: 100,
    },
    stages: [
      { phase: "Spec", rounds: [] },
      { phase: "Plan", rounds: [olderRound, latestRound] },
      { phase: "Build", rounds: [] },
    ],
    pr: null,
    deploy: { status: "none", message: "", sha: null, at: null },
  };
  const node = layout(view).nodes.find((n) => n.id === "Plan-A");
  if (!node) throw new Error("missing Plan-A node");

  const html = render(<NodeInspector node={node} view={view} selectedRound={olderRound} onClose={() => {}} />);
  expect(html).toContain("historical-model");
  expect(html).toContain("historical-architect");
  expect(html).toContain("Context");
  expect(html).toContain(">codebase</button>");
  expect(html).toContain("g1 / a1");
  expect(html).toContain("eliminated");
  expect(html).not.toContain("latest-model");
});

test("ArtifactComparePanel renders phase-specific artifacts and empty state for single candidate", () => {
  const planRound: Round = {
    generation: 1,
    attempt: 1,
    invalidated: null,
    verdict: { kind: "only", winner: "A", text: "A won" },
    candidates: [
      {
        slot: "A",
        run: {
          executionId: "e-a",
          harness: "pi",
          model: "m1",
          state: "accepted",
          attempt: 1,
          infraRetry: 0,
          startedAt: null,
          seconds: 10,
          tokens: 100,
          costUsd: null,
          reason: "",
          artifacts: ["plan"],
        },
        earlier: [],
        review: null,
        earlierReviews: [],
        total: 90,
        eligible: true,
        ineligibleReason: "",
        winner: true,
      },
      {
        slot: "B",
        run: {
          executionId: "e-b",
          harness: "claude",
          model: "m2",
          state: "accepted",
          attempt: 1,
          infraRetry: 0,
          startedAt: null,
          seconds: 12,
          tokens: 120,
          costUsd: null,
          reason: "",
          artifacts: ["plan"],
        },
        earlier: [],
        review: null,
        earlierReviews: [],
        total: 85,
        eligible: true,
        ineligibleReason: "",
        winner: false,
      },
    ],
  };

  const planHtml = render(<ArtifactComparePanel round={planRound} onClose={() => {}} />);
  expect(planHtml).toContain('value="plan"');
  expect(planHtml).not.toContain('value="spec"');

  const singleHtml = render(
    <ArtifactComparePanel round={{ ...planRound, candidates: planRound.candidates.slice(0, 1) }} onClose={() => {}} />,
  );
  expect(singleHtml).toContain("At least two candidates");

  const directedHtml = render(
    <ArtifactComparePanel round={planRound} initialLeftSlot="B" initialRequestKey={2} onClose={() => {}} />,
  );
  expect(directedHtml).toContain('<option value="B" selected="">');
});

test("isActiveCardState includes dispatch, running, and awaiting_ci", () => {
  expect(isActiveCardState("dispatch")).toBe(true);
  expect(isActiveCardState("running")).toBe(true);
  expect(isActiveCardState("awaiting_ci")).toBe(true);
  expect(isActiveCardState("idle")).toBe(false);
  expect(isActiveCardState("ready")).toBe(false);
  expect(isActiveCardState("done")).toBe(false);
  expect(isActiveCardState("blocked")).toBe(false);
  expect(isActiveCardState("cancelled")).toBe(false);
});

test("CardDetailPage ignores stale views from another card and resolves phase only for matching cardId", () => {
  const buildRound: Round = {
    generation: 1,
    attempt: 1,
    invalidated: null,
    verdict: { kind: "only", winner: "A", text: "A won" },
    candidates: [
      {
        slot: "A",
        run: {
          executionId: "e-b",
          harness: "pi",
          model: "m1",
          state: "accepted",
          attempt: 1,
          infraRetry: 0,
          startedAt: 10,
          seconds: 20,
          tokens: 500,
          costUsd: 0.01,
          reason: "",
          artifacts: ["patch"],
        },
        earlier: [],
        review: null,
        earlierReviews: [],
        total: 90,
        eligible: true,
        ineligibleReason: "",
        winner: true,
      },
    ],
  };

  const cardAView: CardView = {
    summary: {
      card: "P-1",
      repo: "owner/repo",
      issue: 1,
      title: "Card A Title Should Not Leak",
      stage: "Spec",
      state: "done",
      reason: "",
      updatedAt: 100,
    },
    stages: [
      { phase: "Spec", rounds: [buildRound] },
      { phase: "Plan", rounds: [] },
      { phase: "Build", rounds: [] },
    ],
    pr: null,
    deploy: { status: "none", message: "", sha: null, at: null },
  };

  const cardBView: CardView = {
    summary: {
      card: "P-2",
      repo: "owner/repo",
      issue: 2,
      title: "Card B Build",
      stage: "Build",
      state: "running",
      reason: "",
      updatedAt: 200,
    },
    stages: [
      { phase: "Spec", rounds: [] },
      { phase: "Plan", rounds: [] },
      { phase: "Build", rounds: [buildRound] },
    ],
    pr: null,
    deploy: { status: "none", message: "", sha: null, at: null },
  };

  expect(resolveInitialPhase(cardAView, "P-2")).toBeNull();
  expect(resolveInitialPhase(cardBView, "P-2")).toBe("Build");

  const staleHtml = render(<CardDetailPage cardId="P-2" view={cardAView} error="" onBack={() => {}} />);
  expect(staleHtml).toContain("Loading details for P-2");
  expect(staleHtml).not.toContain("Card A Title Should Not Leak");
});

test("CardDetailPage displays card workflow and renders start selector on idle card for operators only", () => {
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
  const idleView: CardView = {
    summary: {
      card: "P-9",
      repo: "owner/repo",
      issue: 9,
      title: "Idle Card",
      stage: "Backlog",
      state: "idle",
      workflow: "fast",
      reason: "",
      updatedAt: 100,
    },
    workflow: "fast",
    stages: [
      { phase: "Spec", rounds: [] },
      { phase: "Plan", rounds: [] },
      { phase: "Build", rounds: [] },
    ],
    pr: null,
    deploy: { status: "none", message: "", sha: null, at: null },
  };

  const viewerHtml = render(
    <CardDetailPage cardId="P-9" view={idleView} workflows={workflows} error="" onBack={() => {}} />,
    {
      role: "viewer",
    },
  );
  expect(viewerHtml).toContain('href="/patrol/workflows/fast"');
  expect(viewerHtml).not.toContain("<select");
  expect(viewerHtml).not.toContain(">Start</button>");

  const opHtml = render(
    <CardDetailPage cardId="P-9" view={idleView} workflows={workflows} error="" onBack={() => {}} />,
    {
      role: "operator",
    },
  );
  expect(opHtml).toContain('href="/patrol/workflows/fast"');
  expect(opHtml).toContain("<select");
  expect(opHtml).toContain('value="fast"');
  expect(opHtml).toContain(">Start</button>");
});
