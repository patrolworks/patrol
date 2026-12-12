import { expect, test } from "bun:test";
import type { CardView } from "../types.ts";
import { layout } from "./LifecycleGraph.tsx";

test("the graph connects the selected candidate and marks stages not reached", () => {
  const run = {
    executionId: "e",
    harness: "pi",
    model: "test",
    profile: "agents/analyst",
    memoryUsed: true,
    state: "accepted",
    attempt: 1,
    infraRetry: 0,
    startedAt: null,
    seconds: null,
    tokens: 1,
    costUsd: null,
    reason: "",
    artifacts: [],
  };
  const view: CardView = {
    summary: {
      card: "P-1",
      repo: "example/repo",
      issue: 1,
      title: "Test",
      stage: "spec",
      state: "running",
      reason: "",
      updatedAt: 0,
    },
    stages: [
      {
        phase: "Spec",
        rounds: [
          {
            generation: 1,
            attempt: 1,
            invalidated: null,
            verdict: { kind: "only", winner: "A", text: "A won" },
            candidates: [
              {
                slot: "A",
                run,
                earlier: [],
                review: null,
                earlierReviews: [],
                total: 4,
                eligible: true,
                ineligibleReason: "",
                winner: true,
              },
              {
                slot: "C",
                run,
                earlier: [],
                review: { ...run, summary: null, findings: [], scores: [] },
                earlierReviews: [],
                total: 2,
                eligible: true,
                ineligibleReason: "",
                winner: false,
              },
              {
                slot: "B",
                run,
                earlier: [],
                review: null,
                earlierReviews: [],
                total: null,
                eligible: false,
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
  };
  const graph = layout(view);
  expect(graph.nodes.filter((node) => node.id.startsWith("Spec-") && node.id.endsWith("-review"))).toHaveLength(3);
  expect(graph.nodes.find((node) => node.id === "Spec-A")?.detail).toBe("winner");
  expect(graph.nodes.find((node) => node.id === "Spec-A")?.tone).toBe("winner");
  expect(graph.nodes.find((node) => node.id === "Spec-B")?.detail).toBe("eliminated");
  expect(graph.nodes.find((node) => node.id === "Spec-B")?.tone).toBe("eliminated");
  expect(graph.nodes.find((node) => node.id === "Spec-C")?.tone).toBe("dimmed");
  expect(graph.nodes.find((node) => node.id === "Plan-decision")?.detail).toBe("did not happen");
  expect(graph.edges.find((edge) => edge.to === "Spec-A")?.winner).toBe(true);
  expect(graph.edges.find((edge) => edge.to === "Spec-A")?.d).toStartWith("M ");
  expect(graph.edges.find((edge) => edge.to === "Spec-A")?.d).toContain(" C ");
  expect(graph.edges.find((edge) => edge.to === "Spec-B")?.winner).toBe(false);
  expect(graph.edges.find((edge) => edge.to === "Spec-B")?.eliminated).toBe(true);
  expect(new Set(graph.nodes.map((node) => `${node.x},${node.y}`)).size).toBe(graph.nodes.length);
  const issue = graph.nodes.find((node) => node.id === "issue");
  const decision = graph.nodes.find((node) => node.id === "Spec-decision");
  const laneA = graph.nodes.find((node) => node.id === "Spec-A");
  const laneB = graph.nodes.find((node) => node.id === "Spec-B");
  expect(issue?.y).toBe(decision?.y);
  expect(laneA && laneB && decision ? (laneA.y + laneB.y) / 2 : null).toBe(decision?.y ?? null);
  expect(graph.groups.map((group) => group.phase)).toEqual(["Spec", "Plan", "Build"]);
  expect(graph.groups[0]?.round).toBe("g1 / a1");
  expect(graph.nodes.every((node) => node.y >= 64 && node.y + node.height < graph.height)).toBe(true);

  const recipeGraph = layout(view, "recipe");
  expect(recipeGraph.nodes.find((node) => node.id === "Spec-A")?.meta).toBe("pi / test");
  expect(recipeGraph.nodes.find((node) => node.id === "Spec-A")?.recipeLine).toBe("analyst / context —");
  expect(recipeGraph.nodes.find((node) => node.id === "Spec-A")?.metrics).toBe("1 tok · —");
  expect(recipeGraph.nodes.find((node) => node.id === "Spec-C-review")?.metrics).toBe("1 tok · —");
  expect(graph.nodes.find((node) => node.id === "Spec-A")?.metrics).toBeUndefined();

  const originalRound = view.stages[0]?.rounds[0];
  const firstCandidate = originalRound?.candidates[0];
  if (!originalRound || !firstCandidate) throw new Error("missing test round");
  const historical = {
    ...originalRound,
    generation: 2,
    verdict: { kind: "none" as const, winner: null, text: "No winner" },
    candidates: [{ ...firstCandidate, winner: false, eligible: false }],
  };
  const selected = layout(view, "compact", { phase: "Spec", round: historical });
  expect(selected.nodes.find((node) => node.id === "Spec-A")?.tone).toBe("eliminated");
  expect(selected.nodes.find((node) => node.id === "Spec-C")).toBeUndefined();
  expect(selected.nodes.find((node) => node.id === "Spec-decision")?.detail).toBe("no decision");
  expect(selected.width).toBeLessThan(graph.width + 1);
});

test("a failed deploy is eliminated and a requested one is active; no other status is read", () => {
  const base = {
    summary: {
      card: "P-1",
      repo: "o/r",
      issue: 1,
      title: "t",
      stage: "Build",
      state: "done",
      reason: "",
      updatedAt: 1,
    },
    stages: [
      { phase: "Spec", rounds: [] },
      { phase: "Plan", rounds: [] },
      { phase: "Build", rounds: [] },
    ],
    pr: null,
  } as unknown as CardView;
  const node = (status: CardView["deploy"]["status"]) =>
    layout({ ...base, deploy: { status, message: "", sha: null, at: null } }).nodes.find((n) => n.id === "deploy");
  expect(node("failed")?.tone).toBe("eliminated");
  expect(node("requested")?.tone).toBe("active");
  expect(node("confirm")?.tone).toBe("active");
  expect(node("ok")?.tone).toBe("winner");
  expect(node("none")?.tone).toBe("idle");
});
