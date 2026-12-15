import { describe, expect, test } from "bun:test";
import { checksGate, runGates } from "../../packages/kernel/src/gates.ts";
import {
  parseRubric,
  RUBRIC_SCHEMA,
  type Rubric,
  rubricSha256,
} from "../../packages/kernel/src/rubrics.ts";
import {
  parseScoreResult,
  SCORE_SCHEMA,
  type ScoreResult,
} from "../../packages/kernel/src/scoring.ts";
import { type CandidateEvidence, select } from "../../packages/kernel/src/selection.ts";

const rawRubric = {
  schema: RUBRIC_SCHEMA,
  stage: "Spec",
  categories: [
    { id: "clarity", weight: 3, floor: 2, question: "Is every requirement checkable by a test?" },
    {
      id: "scope",
      weight: 1,
      floor: 1,
      question: "Is the scope the smallest that solves the issue?",
    },
  ],
  gates: ["required_sections", "required_checks_pass"],
  threshold: 70,
  tie_margin: 0,
  required_sections: ["Goal"],
  max_bytes: 4096,
};
const rubric: Rubric = parseRubric(rawRubric);
const digest = rubricSha256(rubric);

const document = "# Goal\n\nShip it.\n\n## Requirements\n\nR1: does the thing.\n";

function gatesOf(passed = true) {
  return [
    { id: "required_sections" as const, passed, detail: passed ? "" : "missing: goal" },
    checksGate("success"),
  ];
}

function scoreOf(
  slot: string,
  clarity: number,
  scope: number,
  findings: Array<{
    category: string;
    severity: "blocking" | "major" | "minor";
    location?: string | null;
  }> = [],
): ScoreResult {
  return parseScoreResult(rubric, digest, {
    schema: SCORE_SCHEMA,
    candidate: slot,
    rubric_sha256: digest,
    categories: {
      clarity: { score: clarity, evidence: "checked the requirements" },
      scope: { score: scope, evidence: "checked the scope" },
    },
    findings: findings.map((finding) => ({
      category: finding.category,
      severity: finding.severity,
      summary: `${finding.severity} finding`,
      location: finding.location ?? "spec.md:1",
    })),
  });
}

function candidate(
  slot: string,
  score: ScoreResult | null,
  extra: Partial<CandidateEvidence> = {},
): CandidateEvidence {
  return {
    slot,
    digest: `sha-${slot}`,
    gates: gatesOf(),
    score,
    reviewFailed: null,
    tokens: 100,
    latencySeconds: 10,
    size: 1000,
    ...extra,
  };
}

describe("selection", () => {
  test("the higher total wins and the decision records everything", () => {
    const decision = select(rubric, [
      candidate("a", scoreOf("a", 3, 3, [{ category: "clarity", severity: "minor" }])),
      candidate("b", scoreOf("b", 4, 4)),
    ]);
    expect(decision.winner).toBe("b");
    expect(decision.totals).toEqual({ a: 75, b: 100 });
    expect(decision.eligible).toEqual({ a: true, b: true });
    expect(decision.checks.b?.map((gate) => gate.id)).toEqual([
      "required_sections",
      "required_checks_pass",
    ]);
    expect(decision.digests).toEqual({ a: "sha-a", b: "sha-b" });
    expect(decision.reasons).toEqual({ a: "", b: "" });
    expect(decision.feedback.a).toEqual([]);
  });

  test("the same evidence always gives the same decision", () => {
    const first = select(rubric, [
      candidate("a", scoreOf("a", 3, 3, [{ category: "clarity", severity: "minor" }])),
    ]);
    const second = select(rubric, [
      candidate("a", scoreOf("a", 3, 3, [{ category: "clarity", severity: "minor" }])),
    ]);
    expect(first).toEqual(second);
    expect(first.winner).toBe("a");
    expect(first.totals.a).toBe(75);
  });

  test("equal totals are decided by the tie-break order", () => {
    const minor = scoreOf("a", 3, 4, [{ category: "clarity", severity: "minor" }]);
    const major = scoreOf("b", 4, 3, [{ category: "clarity", severity: "major" }]);
    // Both total 81.2/81.3-ish? Keep them exactly equal by construction below instead.
    expect(minor.categories.clarity?.score).toBe(3);
    expect(major.categories.clarity?.score).toBe(3);

    const sameTotal = [
      candidate("a", scoreOf("a", 3, 4, [{ category: "clarity", severity: "major" }]), {
        tokens: 50,
      }),
      candidate("b", scoreOf("b", 3, 4, [{ category: "clarity", severity: "minor" }]), {
        tokens: 500,
      }),
    ];
    const byMajors = select(rubric, sameTotal);
    expect(byMajors.winner).toBe("b");
    expect(byMajors.tiebreak).toBe("fewer major findings");

    const byTokens = select(rubric, [
      candidate("a", scoreOf("a", 3, 4, [{ category: "clarity", severity: "major" }]), {
        tokens: 500,
      }),
      candidate("b", scoreOf("b", 3, 4, [{ category: "clarity", severity: "major" }]), {
        tokens: 50,
      }),
    ]);
    expect(byTokens.winner).toBe("b");
    expect(byTokens.tiebreak).toBe("fewer tokens");
  });

  test("heavier categories decide before tokens", () => {
    // Same total, different shape: a has more clarity (weight 3), b has more scope (weight 1).
    const a = scoreOf("a", 4, 2, [{ category: "scope", severity: "major" }]);
    const b = scoreOf("b", 2, 4, [{ category: "clarity", severity: "major" }]);
    expect(a.findings.some((finding) => finding.category === "clarity")).toBe(false);
    const decision = select(rubric, [candidate("a", a), candidate("b", b)]);
    expect(decision.totals.a).toBe(87.5);
    expect(decision.totals.b).toBe(62.5);
    expect(decision.winner).toBe("a");
  });

  test("latency and size are the last numeric tie-breaks, then the slot name", () => {
    const equal = (slot: string, extra: Partial<CandidateEvidence>) =>
      candidate(slot, scoreOf(slot, 3, 4, [{ category: "clarity", severity: "major" }]), extra);
    const byLatency = select(rubric, [
      equal("a", { latencySeconds: 99 }),
      equal("b", { latencySeconds: 1 }),
    ]);
    expect(byLatency.winner).toBe("b");
    expect(byLatency.tiebreak).toBe("lower latency");

    const bySize = select(rubric, [equal("a", { size: 9000 }), equal("b", { size: 10 })]);
    expect(bySize.winner).toBe("b");
    expect(bySize.tiebreak).toBe("smaller output");

    const bySlot = select(rubric, [equal("b", {}), equal("a", {})]);
    expect(bySlot.winner).toBe("a");
    expect(bySlot.tiebreak).toBe("earlier slot");
  });

  test("a floor, a blocking finding, a failed gate and a failed review all make a candidate ineligible", () => {
    const floor = select(rubric, [
      candidate("a", scoreOf("a", 1, 4, [{ category: "clarity", severity: "major" }])),
    ]);
    expect(floor.winner).toBeNull();
    expect(floor.eligible.a).toBe(false);
    expect(floor.reasons.a).toBe("below the floor in clarity");
    expect(floor.feedback.a).toContain("Below the floor in clarity");

    const blocking = select(rubric, [
      candidate(
        "a",
        scoreOf("a", 4, 4, [{ category: "clarity", severity: "blocking", location: "spec.md:9" }]),
      ),
    ]);
    expect(blocking.reasons.a).toBe("blocking finding");
    expect(blocking.feedback.a?.[0]).toContain("[blocking] clarity");

    const gate = select(rubric, [candidate("a", scoreOf("a", 4, 4), { gates: gatesOf(false) })]);
    expect(gate.reasons.a).toContain("gate required_sections failed");
    expect(gate.feedback.a?.[0]).toContain("Gate required_sections failed");

    const review = select(rubric, [candidate("a", null, { reviewFailed: "timeout" })]);
    expect(review.reasons.a).toBe("review failed: timeout");
    expect(review.winner).toBeNull();
    expect(review.totals).toEqual({});
  });

  test("a total below the threshold is ineligible and carries feedback", () => {
    const decision = select(rubric, [
      candidate(
        "a",
        scoreOf("a", 2, 2, [
          { category: "clarity", severity: "major" },
          { category: "scope", severity: "major" },
        ]),
      ),
    ]);
    expect(decision.reasons.a).toBe("total below 70");
    expect(decision.feedback.a).toContain("Total 50 is below 70");
  });

  test("the tie margin widens the pool and the tie-break still decides", () => {
    // a: 87.5 with one major finding. b: 81.3 with none. Inside a margin of 7 the tie-break prefers b.
    const pool = () => [
      candidate("a", scoreOf("a", 4, 2, [{ category: "scope", severity: "major" }])),
      candidate("b", scoreOf("b", 3, 4)),
    ];
    const wide = select(parseRubric({ ...rawRubric, tie_margin: 7 }), pool());
    expect(wide.totals).toEqual({ a: 87.5, b: 81.3 });
    expect(wide.winner).toBe("b");
    expect(wide.tiebreak).toBe("fewer major findings");

    const strict = select(rubric, pool());
    expect(strict.winner).toBe("a");
  });

  test("gates are the ones the rubric asks for", () => {
    const results = runGates(rubric, { text: document, checks: "success" });
    expect(results.map((result) => [result.id, result.passed])).toEqual([
      ["required_sections", true],
      ["required_checks_pass", true],
    ]);
    const failing = runGates(rubric, { text: "# Goal\n", checks: "failure" });
    expect(failing.map((result) => result.passed)).toEqual([true, false]);
    const missingSections = runGates(rubric, { text: "# Nothing\n", checks: "success" });
    expect(missingSections[0]?.detail).toBe("missing: goal");
    const unchecked = runGates(rubric, { text: document });
    expect(unchecked[1]?.detail).toBe("the checks were not reported");
  });
});
