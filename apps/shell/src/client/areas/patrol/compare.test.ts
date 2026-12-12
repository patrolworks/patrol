import { expect, test } from "bun:test";
import { latestDecided, recipeComparison, scoreRows, shortHash, shortProfile, verdictSummary } from "./compare.ts";
import type { CardView, Round, Run } from "./types.ts";

const run: Run = {
  executionId: "e",
  harness: "pi",
  model: "test",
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

const candidate = (slot: string, score: number, extra: Partial<Run> = {}, eligible = true) => ({
  slot,
  run: { ...run, ...extra },
  earlier: [],
  review: { ...run, summary: null, findings: [], scores: [{ category: "coverage", score, evidence: "evidence" }] },
  earlierReviews: [],
  total: score,
  eligible,
  ineligibleReason: eligible ? "" : "blocking finding",
  winner: slot === "A",
});

const round: Round = {
  generation: 1,
  attempt: 1,
  invalidated: null,
  verdict: { kind: "only", winner: "A", text: "" },
  candidates: [candidate("A", 4), candidate("B", 3)],
};

test("marks different scores and hides scores until the decision", () => {
  expect(scoreRows(round)[0]).toMatchObject({ category: "coverage", differs: true });
  expect(scoreRows({ ...round, candidates: [candidate("A", 4), candidate("B", 4)] })[0]?.differs).toBe(false);
  expect(scoreRows({ ...round, verdict: { kind: "pending", winner: null, text: "" } })).toEqual([]);
});

test("selects the latest phase with a decision", () => {
  const view: CardView = {
    summary: { card: "P-1", repo: "a/b", issue: 1, title: "", stage: "", state: "", reason: "", updatedAt: 0 },
    stages: [
      { phase: "Spec", rounds: [round] },
      { phase: "Plan", rounds: [round] },
      { phase: "Build", rounds: [] },
    ],
    pr: null,
    deploy: { status: "none", message: "", sha: null, at: null },
  };
  expect(latestDecided(view)).toBe("Plan");
  expect(latestDecided({ ...view, stages: [] })).toBeNull();
});

test("detects which recipe axes varied between parallel candidates", () => {
  const abRound: Round = {
    generation: 1,
    attempt: 1,
    invalidated: null,
    verdict: { kind: "highest", winner: "A", text: "A won" },
    candidates: [
      candidate("A", 95, {
        harness: "claude",
        model: "sonnet-4",
        effort: "high",
        profile: "agents/developer",
        profileHash: "1111aaaa2222",
        memoryUsed: true,
        contextUsed: true,
        inputs: [
          { kind: "issue", id: "a1", sha256: "s1" },
          { kind: "memory", id: "a2", sha256: "s2" },
        ],
      }),
      candidate(
        "B",
        82,
        {
          harness: "pi",
          model: "kimi-k3",
          effort: "high",
          profile: "agents/developer",
          profileHash: "1111aaaa2222",
          memoryUsed: false,
          contextUsed: false,
          inputs: [{ kind: "issue", id: "a1", sha256: "s1" }],
        },
        false,
      ),
    ],
  };

  const compared = recipeComparison(abRound);
  expect(compared.hasDetails).toBe(true);
  expect(compared.varies).toEqual({
    harness: true,
    model: true,
    effort: false,
    profile: false,
    memory: true,
    context: true,
    inputs: true,
  });
  expect(shortProfile("agents/developer")).toBe("developer");
  expect(shortHash("1111aaaa2222")).toBe("1111aaaa");

  const summary = verdictSummary(abRound);
  expect(summary).toEqual({
    winnerSlot: "A",
    winnerTotal: 95,
    runnerUpTotal: null,
    margin: null,
    decisiveLabels: ["patrol.score.coverage"],
    eliminated: [{ slot: "B", reason: "blocking finding" }],
  });
});
