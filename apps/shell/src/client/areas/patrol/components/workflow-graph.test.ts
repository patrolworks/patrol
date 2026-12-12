import { expect, test } from "bun:test";
import type { WorkflowView } from "../types.ts";
import { workflowGraph } from "./workflow-graph.ts";

const DEFAULT_WORKFLOW: WorkflowView = {
  name: "default",
  description: "Two candidates per phase",
  default: true,
  handoff: "automatic",
  maxReviewAttempts: 2,
  enabledThrough: "Build",
  stages: [
    {
      phase: "Spec",
      rubric: "spec",
      candidates: [
        { slot: "A", agent: "spec-a", harness: "claude", model: "sonnet", effort: "high", contexts: ["repo"] },
        { slot: "B", agent: "spec-b", harness: "codex", model: "gpt-5", effort: "medium", contexts: ["repo"] },
      ],
      reviewer: { agent: "reviewer", harness: "pi", model: "gemini", effort: null, contexts: [] },
      reviewerFallback: { agent: "reviewer-fb", harness: "claude", model: "opus", effort: "low", contexts: [] },
    },
    {
      phase: "Plan",
      rubric: "plan",
      candidates: [
        { slot: "A", agent: "plan-a", harness: "claude", model: "sonnet", effort: "high", contexts: ["repo", "spec"] },
        { slot: "B", agent: "plan-b", harness: "codex", model: "gpt-5", effort: "medium", contexts: ["repo", "spec"] },
      ],
      reviewer: { agent: "reviewer", harness: "pi", model: "gemini", effort: null, contexts: [] },
      reviewerFallback: null,
    },
    {
      phase: "Build",
      rubric: "build",
      candidates: [
        { slot: "A", agent: "build-a", harness: "codex", model: "gpt-5", effort: "high", contexts: ["repo", "plan"] },
        { slot: "B", agent: "build-b", harness: "claude", model: "opus", effort: "high", contexts: ["repo", "plan"] },
      ],
      reviewer: { agent: "reviewer", harness: "pi", model: "gemini", effort: null, contexts: [] },
      reviewerFallback: null,
    },
  ],
};

const FAST_WORKFLOW: WorkflowView = {
  name: "fast",
  description: "One candidate per phase",
  default: false,
  handoff: "manual",
  maxReviewAttempts: 1,
  enabledThrough: "Build",
  stages: [
    {
      phase: "Spec",
      rubric: "spec",
      candidates: [
        { slot: "A", agent: "spec-fast", harness: "claude", model: "sonnet", effort: null, contexts: ["repo"] },
      ],
      reviewer: { agent: "reviewer", harness: "codex", model: "gpt-5", effort: null, contexts: [] },
      reviewerFallback: { agent: "reviewer-fb", harness: "pi", model: "gemini", effort: null, contexts: [] },
    },
    {
      phase: "Plan",
      rubric: "plan",
      candidates: [
        {
          slot: "A",
          agent: "plan-fast",
          harness: "claude",
          model: "sonnet",
          effort: "medium",
          contexts: ["repo", "spec"],
        },
      ],
      reviewer: { agent: "reviewer", harness: "codex", model: "gpt-5", effort: null, contexts: [] },
      reviewerFallback: null,
    },
    {
      phase: "Build",
      rubric: "build",
      candidates: [
        { slot: "A", agent: "build-fast", harness: "claude", model: "opus", effort: null, contexts: ["repo", "plan"] },
      ],
      reviewer: { agent: "reviewer", harness: "codex", model: "gpt-5", effort: null, contexts: [] },
      reviewerFallback: null,
    },
  ],
};

function assertNoOverlaps(nodes: { id: string; x: number; y: number; width: number; height: number }[]) {
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const a = nodes[i]!;
      const b = nodes[j]!;
      const overlapX = a.x < b.x + b.width && a.x + a.width > b.x;
      const overlapY = a.y < b.y + b.height && a.y + a.height > b.y;
      expect(overlapX && overlapY, `overlap between ${a.id} and ${b.id}`).toBe(false);
    }
  }
}

function assertIdleOnly(layout: ReturnType<typeof workflowGraph>) {
  for (const node of layout.nodes) {
    expect(node.tone).toBe("idle");
    expect(Boolean(node.winner)).toBe(false);
    expect(node.metrics).toBeUndefined();
    expect(node.scoreBadge).toBeUndefined();
  }
  for (const edge of layout.edges) {
    expect(edge.winner).toBe(false);
    expect(edge.active).toBe(false);
    expect(edge.eliminated).toBe(false);
  }
}

test("workflowGraph builds default workflow with 2 candidates, reviewer, dashed fallback, and no overlaps", () => {
  const first = workflowGraph(DEFAULT_WORKFLOW);
  const second = workflowGraph(DEFAULT_WORKFLOW);
  expect(first).toEqual(second);

  const ids = first.nodes.map((n) => n.id);
  expect(ids).toEqual([
    "issue",
    "Spec-A",
    "Spec-B",
    "Spec-reviewer",
    "Spec-reviewer-fallback",
    "Spec-decision",
    "Plan-A",
    "Plan-B",
    "Plan-reviewer",
    "Plan-decision",
    "Build-A",
    "Build-B",
    "Build-reviewer",
    "Build-decision",
    "delivery",
  ]);

  const specA = first.nodes.find((n) => n.id === "Spec-A");
  expect(specA?.recipeLine).toBe("claude/sonnet (high)");
  expect(specA?.contextLine).toBe("repo");

  const specFb = first.nodes.find((n) => n.id === "Spec-reviewer-fallback");
  expect(specFb?.recipeLine).toBe("claude/opus (low)");
  expect(specFb?.contextLine).toBe("no context");

  const dashedEdges = first.edges.filter((e) => e.dashed);
  expect(dashedEdges.map((e) => e.id)).toEqual([
    "Spec-A->Spec-reviewer-fallback",
    "Spec-B->Spec-reviewer-fallback",
    "Spec-reviewer-fallback->Spec-decision",
  ]);
  expect(first.edges.some((e) => e.id === "issue->Spec-A" && !e.dashed)).toBe(true);
  expect(first.edges.some((e) => e.id === "Build-decision->delivery" && !e.dashed)).toBe(true);

  assertIdleOnly(first);
  assertNoOverlaps(first.nodes);
});

test("workflowGraph builds fast workflow with 1 candidate per phase and distinct reviewer", () => {
  const layout = workflowGraph(FAST_WORKFLOW);
  const ids = layout.nodes.map((n) => n.id);
  expect(ids).toEqual([
    "issue",
    "Spec-A",
    "Spec-reviewer",
    "Spec-reviewer-fallback",
    "Spec-decision",
    "Plan-A",
    "Plan-reviewer",
    "Plan-decision",
    "Build-A",
    "Build-reviewer",
    "Build-decision",
    "delivery",
  ]);

  const specA = layout.nodes.find((n) => n.id === "Spec-A");
  expect(specA?.recipeLine).toBe("claude/sonnet");
  const specReviewer = layout.nodes.find((n) => n.id === "Spec-reviewer");
  expect(specReviewer?.recipeLine).toBe("codex/gpt-5");

  expect(layout.edges.filter((e) => e.dashed).map((e) => e.id)).toEqual([
    "Spec-A->Spec-reviewer-fallback",
    "Spec-reviewer-fallback->Spec-decision",
  ]);

  assertIdleOnly(layout);
  assertNoOverlaps(layout.nodes);
});
