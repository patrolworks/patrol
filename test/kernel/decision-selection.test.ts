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
  type ScoredScoreResult,
  ScoreError,
  type ScoreExpectation,
  type ScoreResult,
  total,
} from "../../packages/kernel/src/scoring.ts";
import {
  type CandidateEvidence,
  SelectionError,
  select,
} from "../../packages/kernel/src/selection.ts";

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
const HEAD = "a".repeat(40);
const INPUT = { kind: "spec", id: "spec-1", sha256: "e".repeat(64) };
const expected: ScoreExpectation = {
  expectedCandidate: "a",
  expectedExecutionId: "exec-1",
  expectedStage: "spec-review",
  expectedInputs: [INPUT],
  expectedHeadSha: HEAD,
};
const requirementsRubric = parseRubric({
  ...rawRubric,
  gates: ["requirement_ids"],
  required_sections: ["Goal"],
});

const document = "# Goal\n\nShip it.\n\n## Requirements\n\nR1: does the thing.\n";

const CANONICAL_GATES = [
  "contract_valid",
  "required_sections",
  "requirement_ids",
  "max_size",
  "requirements_covered",
  "tasks_have_tests",
  "patch_applies",
  "required_checks_pass",
  "no_tests_deleted",
] as const;

const STAGE_GATE_IDS = ["contract_valid", "requirements_covered", "tasks_have_tests"] as const;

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
): ScoredScoreResult {
  const parsed = parseScoreResult(
    rubric,
    digest,
    {
      schema_version: 1,
      execution_id: expected.expectedExecutionId,
      stage: expected.expectedStage,
      summary: "Reviewed candidate against the checklist rubric.",
      observed_head_sha: expected.expectedHeadSha,
      inputs: expected.expectedInputs,
      prerequisite: null,
      status: "scored",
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
    },
    { ...expected, expectedCandidate: slot },
  );
  if (parsed.status !== "scored") throw new Error("expected a scored result");
  return parsed;
}

function blockedScoreOf(slot: string, prerequisite: string): ScoreResult {
  const parsed = parseScoreResult(
    rubric,
    digest,
    {
      schema_version: 1,
      execution_id: expected.expectedExecutionId,
      stage: expected.expectedStage,
      summary: "Blocked review.",
      observed_head_sha: expected.expectedHeadSha,
      inputs: expected.expectedInputs,
      prerequisite,
      status: "blocked",
      candidate: slot,
      rubric_sha256: digest,
    },
    { ...expected, expectedCandidate: slot },
  );
  if (parsed.status !== "blocked") throw new Error("expected a blocked result");
  return parsed;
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

  test("a blocked review is ineligible with review blocked reason and no total", () => {
    const blocked = blockedScoreOf("a", "missing issue artifact");
    expect(() => total(rubric, blocked)).toThrow(ScoreError);
    const decision = select(rubric, [candidate("a", blocked)]);
    expect(decision.winner).toBeNull();
    expect(decision.eligible.a).toBe(false);
    expect(decision.reasons.a).toBe("review blocked: missing issue artifact");
    expect(decision.totals).toEqual({});
    expect(decision.feedback.a).toContain("Review blocked: missing issue artifact");

    const mixed = select(rubric, [candidate("a", blocked), candidate("b", scoreOf("b", 4, 4))]);
    expect(mixed.winner).toBe("b");
    expect(mixed.totals).toEqual({ b: 100 });
    expect(mixed.eligible.a).toBe(false);
    expect(mixed.reasons.a).toBe("review blocked: missing issue artifact");
  });

  test("the half-to-even 56.25 replay flips a threshold cut from 56.3 to 56.2", () => {
    // weights 3 and 1, scores 2 and 3: points 9, 56.25 -> 56.2; both categories stay at or above their floors.
    const exact = scoreOf("a", 2, 3, [{ category: "clarity", severity: "major" }]);
    expect(total(rubric, exact)).toBe(56.2);
    const strict = select(parseRubric({ ...rawRubric, threshold: 56.3 }), [candidate("a", exact)]);
    expect(strict.winner).toBeNull();
    expect(strict.eligible.a).toBe(false);
    expect(strict.reasons.a).toBe("total below 56.3");
    const pass = select(parseRubric({ ...rawRubric, threshold: 56.2 }), [candidate("a", exact)]);
    expect(pass.winner).toBe("a");
    expect(pass.eligible.a).toBe(true);
  });

  test("the tie margin widens the pool and the tie-break still decides", () => {
    // a: 87.5 with one major finding. b: 81.2 with none. Inside a margin of 7 the tie-break prefers b.
    const pool = () => [
      candidate("a", scoreOf("a", 4, 2, [{ category: "scope", severity: "major" }])),
      candidate("b", scoreOf("b", 3, 4)),
    ];
    const wide = select(parseRubric({ ...rawRubric, tie_margin: 7 }), pool());
    expect(wide.totals).toEqual({ a: 87.5, b: 81.2 });
    expect(wide.winner).toBe("b");
    expect(wide.tiebreak).toBe("fewer major findings");

    const strict = select(rubric, pool());
    expect(strict.winner).toBe("a");
  });

  test("a score written for another slot cannot win", () => {
    const stolen = scoreOf("b", 4, 4);
    expect(() => select(rubric, [candidate("a", stolen)])).toThrow(SelectionError);
    let code = "none";
    try {
      select(rubric, [candidate("a", stolen)]);
    } catch (error) {
      code = error instanceof SelectionError ? error.code : "other";
    }
    expect(code).toBe("selection");
  });

  test("two candidates cannot share a slot", () => {
    let code = "none";
    try {
      select(rubric, [candidate("a", scoreOf("a", 3, 4)), candidate("a", scoreOf("a", 4, 4))]);
    } catch (error) {
      code = error instanceof SelectionError ? error.code : "other";
    }
    expect(code).toBe("selection");
  });

  test("the heaviest categories decide when totals and major counts tie", () => {
    // Both total 81.2 with one major finding each; a has the heavier category higher (4 vs 3),
    // and b has fewer tokens, so the heavy-category rule has to come before tokens.
    const a = scoreOf("a", 4, 1, [{ category: "scope", severity: "major" }]);
    const b = scoreOf("b", 3, 4, [{ category: "clarity", severity: "major" }]);
    const decision = select(rubric, [
      candidate("a", a, { tokens: 9000 }),
      candidate("b", b, { tokens: 1 }),
    ]);
    expect(decision.totals).toEqual({ a: 81.2, b: 81.2 });
    expect(decision.winner).toBe("a");
    expect(decision.tiebreak).toBe("higher score in the heaviest categories");
  });

  test("gates are the ones the rubric asks for", () => {
    const results = runGates(rubric, { text: document, checks: "success" });
    expect(results.map((result) => [result.id, result.passed])).toEqual([
      ["required_sections", true],
      ["required_checks_pass", true],
    ]);
    const failing = runGates(rubric, { text: "# Goal\n", checks: "failure" });
    expect(failing.map((result) => [result.id, result.passed])).toEqual([
      ["required_sections", true],
      ["required_checks_pass", false],
    ]);
    // B2: the failing gate must be a failing verdict, not only a detail string.
    const missingSections = runGates(rubric, { text: "# Nothing\n", checks: "success" });
    expect(missingSections[0]?.passed).toBe(false);
    expect(missingSections[0]?.detail).toBe("missing: goal");
    const unchecked = runGates(rubric, { text: document });
    expect(unchecked[1]?.passed).toBe(false);
    expect(unchecked[1]?.detail).toBe("the checks were not reported");
  });

  test("requirement ids must be written as R1: lines", () => {
    const withRequirements = runGates(rubric, { text: document, checks: "success" });
    expect(withRequirements[0]?.passed).toBe(true);
    const without = runGates(requirementsRubric, { text: "# Goal\n\nno requirement here\n" });
    expect(without).toEqual([
      { id: "requirement_ids", passed: false, detail: "no requirement written as `R1: ...`" },
    ]);
    const numbering = runGates(requirementsRubric, {
      text: "R2: second\nR1: first\nR3: third\n",
    });
    expect(numbering[0]?.passed).toBe(true);
  });

  test("a candidate larger than the byte cap is refused", () => {
    const capped = parseRubric({ ...rawRubric, gates: ["max_size"], max_bytes: 40 });
    expect(runGates(capped, { text: "# Goal\n", checks: "success" })).toEqual([
      { id: "max_size", passed: true, detail: "" },
    ]);
    const tooLarge = runGates(capped, { text: `# Goal\n${"x".repeat(100)}`, checks: "success" });
    expect(tooLarge[0]?.passed).toBe(false);
    expect(tooLarge[0]?.detail).toContain("bytes > 40");
  });

  test("a patch that does not apply, or was not checked, is refused", () => {
    const patchRubric = parseRubric({ ...rawRubric, gates: ["patch_applies"] });
    expect(runGates(patchRubric, { text: "diff", patchApplies: true })[0]?.passed).toBe(true);
    const refused = runGates(patchRubric, { text: "diff", patchApplies: false });
    expect(refused[0]?.passed).toBe(false);
    expect(refused[0]?.detail).toBe("the patch does not apply");
    // B4: no facts must never pass.
    const missing = runGates(patchRubric, { text: "diff" });
    expect(missing[0]?.passed).toBe(false);
    expect(missing[0]?.detail).toBe("the patch was not checked");
  });

  test("deleting a test file is refused", () => {
    const deletionRubric = parseRubric({ ...rawRubric, gates: ["no_tests_deleted"] });
    const deletesTest = [
      "diff --git a/test/kernel/decision.test.ts b/test/kernel/decision.test.ts",
      "deleted file mode 100644",
      "index 111..000",
    ].join("\n");
    const deleting = runGates(deletionRubric, { text: deletesTest });
    expect(deleting[0]?.passed).toBe(false);
    expect(deleting[0]?.detail).toContain("test/kernel/decision.test.ts");
    const deletesSource = [
      "diff --git a/packages/kernel/src/gates.ts b/packages/kernel/src/gates.ts",
      "deleted file mode 100644",
      "index 111..000",
    ].join("\n");
    expect(runGates(deletionRubric, { text: deletesSource })[0]?.passed).toBe(true);
  });

  test("all nine canonical gates run in order and the stage facts fail closed when missing", () => {
    const allGates = parseRubric({ ...rawRubric, gates: [...CANONICAL_GATES] });
    const missing = runGates(allGates, { text: document });
    expect(missing.map((result) => result.id)).toEqual([...CANONICAL_GATES]);
    const missingById = new Map(missing.map((result) => [result.id, result]));
    for (const id of STAGE_GATE_IDS) {
      expect(missingById.get(id)?.passed).toBe(false);
      expect(missingById.get(id)?.detail.length ?? 0).toBeGreaterThan(0);
    }

    const present = runGates(allGates, {
      text: document,
      patchApplies: true,
      checks: "success",
      contractValid: true,
      requirementsCovered: true,
      tasksHaveTests: true,
    });
    expect(present.map((result) => result.id)).toEqual([...CANONICAL_GATES]);
    for (const result of present) {
      expect(result.passed, result.id).toBe(true);
      expect(result.detail, result.id).toBe("");
    }

    const failing = runGates(allGates, {
      text: document,
      contractValid: false,
      requirementsCovered: false,
      tasksHaveTests: false,
    });
    const failingById = new Map(failing.map((result) => [result.id, result]));
    for (const id of STAGE_GATE_IDS) {
      expect(failingById.get(id)?.passed).toBe(false);
      expect(failingById.get(id)?.detail.length ?? 0).toBeGreaterThan(0);
    }
  });
});
