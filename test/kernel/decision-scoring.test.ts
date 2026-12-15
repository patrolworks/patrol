import { describe, expect, test } from "bun:test";
import { validateScoreResult } from "../../packages/contracts/src/index.ts";
import {
  parseRubric,
  RUBRIC_SCHEMA,
  type Rubric,
  rubricSha256,
} from "../../packages/kernel/src/rubrics.ts";
import {
  belowFloor,
  blockingFindings,
  parseScoreResult,
  type ScoredScoreResult,
  ScoreError,
  type ScoreExpectation,
  type ScoreResult,
  scoreWire,
  total,
} from "../../packages/kernel/src/scoring.ts";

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
  gates: ["required_sections"],
  threshold: 70,
  tie_margin: 4,
  required_sections: ["Goal"],
  max_bytes: 4096,
};
const rubric = parseRubric(rawRubric);
const digest = rubricSha256(rubric);
const rubricPlan = parseRubric({ ...rawRubric, stage: "Plan" });
const digestPlan = rubricSha256(rubricPlan);

const HEAD = "a".repeat(40);
const ARTIFACT = "e".repeat(64);
const INPUT = { kind: "spec", id: "spec-1", sha256: ARTIFACT };
const expected: ScoreExpectation = {
  expectedCandidate: "candidate-a",
  expectedExecutionId: "exec-1",
  expectedStage: "spec-review",
  expectedInputs: [INPUT],
  expectedHeadSha: HEAD,
};

function score(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: 1,
    execution_id: "exec-1",
    stage: "spec-review",
    summary: "Reviewed candidate-a against the spec rubric.",
    observed_head_sha: HEAD,
    inputs: [INPUT],
    prerequisite: null,
    status: "scored",
    candidate: "candidate-a",
    rubric_sha256: digest,
    categories: {
      clarity: { score: 4, evidence: "requirements:1-6 name one test each" },
      scope: { score: 2, evidence: "drops the migration path the issue needs" },
    },
    findings: [
      {
        category: "scope",
        severity: "major",
        summary: "drops the migration path",
        location: "spec.md:12",
      },
    ],
    ...overrides,
  };
}

function blockedScore(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: 1,
    execution_id: "exec-1",
    stage: "spec-review",
    summary: "Blocked review: artifact is empty.",
    observed_head_sha: HEAD,
    inputs: [INPUT],
    prerequisite: "artifact is empty",
    status: "blocked",
    candidate: "candidate-a",
    rubric_sha256: digest,
    ...overrides,
  };
}

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof ScoreError ? error.code : "other";
  }
  return "none";
}

function parseWith(
  value: Record<string, unknown>,
  options: { context?: ScoreExpectation; currentRubric?: Rubric; currentDigest?: string } = {},
): ScoreResult {
  return parseScoreResult(
    options.currentRubric ?? rubric,
    options.currentDigest ?? digest,
    value,
    options.context ?? expected,
  );
}

function parseScored(
  value: Record<string, unknown> = score(),
  options: { context?: ScoreExpectation; currentRubric?: Rubric; currentDigest?: string } = {},
): ScoredScoreResult {
  const parsed = parseWith(value, options);
  if (parsed.status !== "scored") throw new Error("expected a scored result");
  return parsed;
}

describe("canonical ScoreResult scoring", () => {
  test("a scored score is validated against the rubric and caller context", () => {
    const parsed = parseScored();
    expect(parsed.status).toBe("scored");
    expect(parsed.executionId).toBe("exec-1");
    expect(parsed.stage).toBe("spec-review");
    expect(parsed.observedHeadSha).toBe(HEAD);
    expect(parsed.inputs).toEqual([INPUT]);
    expect(parsed.candidate).toBe("candidate-a");
    expect(parsed.rubricSha256).toBe(digest);
    expect(parsed.categories.clarity?.score).toBe(4);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.adjusted).toEqual([]);
    expect(parsed.prerequisite).toBeNull();
    expect(validateScoreResult(score())).toEqual([]);
  });

  test("a blocked score parses without categories/findings and has no total", () => {
    const raw = blockedScore();
    expect(validateScoreResult(raw)).toEqual([]);
    const parsed = parseWith(raw);
    expect(parsed.status).toBe("blocked");
    expect(parsed.prerequisite).toBe("artifact is empty");
    expect(Object.hasOwn(parsed, "categories")).toBe(false);
    expect(Object.hasOwn(parsed, "findings")).toBe(false);
    expect(() => total(rubric, parsed)).toThrow(ScoreError);
    const wire = scoreWire(parsed);
    expect(wire.status).toBe("blocked");
    expect(Object.hasOwn(wire, "categories")).toBe(false);
    expect(Object.hasOwn(wire, "findings")).toBe(false);
    expect(validateScoreResult(wire)).toEqual([]);
  });

  test("optional outputs and skills_used are preserved and validated", () => {
    const raw = score({
      outputs: [{ kind: "spec", filename: "spec.md" }],
      skills_used: ["patrol-spec-reviewer:spec-review"],
    });
    expect(validateScoreResult(raw)).toEqual([]);
    const parsed = parseScored(raw);
    expect(parsed.outputs).toEqual([{ kind: "spec", filename: "spec.md" }]);
    expect(parsed.skillsUsed).toEqual(["patrol-spec-reviewer:spec-review"]);
    expect(scoreWire(parsed).outputs).toEqual([{ kind: "spec", filename: "spec.md" }]);
  });

  test("the total is the weighted formula rounded half to even", () => {
    expect(total(rubric, parseScored())).toBe(87.5);
    const perfect = parseScored(
      score({
        categories: {
          clarity: { score: 4, evidence: "clean" },
          scope: { score: 4, evidence: "clean" },
        },
        findings: [],
      }),
    );
    expect(total(rubric, perfect)).toBe(100);
    const zero = parseScored(
      score({
        categories: {
          clarity: { score: 0, evidence: "absent" },
          scope: { score: 0, evidence: "absent" },
        },
        findings: [
          { category: "clarity", severity: "major", summary: "absent", location: "spec.md:1" },
          { category: "scope", severity: "major", summary: "absent", location: "spec.md:2" },
        ],
      }),
    );
    expect(total(rubric, zero)).toBe(0);
  });

  test("a score of four with a finding is lowered to three internally and in normalized wire", () => {
    const raw = score({
      categories: {
        clarity: { score: 4, evidence: "one vague line" },
        scope: { score: 2, evidence: "drops a path" },
      },
      findings: [
        {
          category: "clarity",
          severity: "minor",
          summary: "one vague line",
          location: "spec.md:3",
        },
        { category: "scope", severity: "major", summary: "drops a path", location: "spec.md:12" },
      ],
    });
    expect(validateScoreResult(raw)).toEqual([]);
    const parsed = parseScored(raw);
    expect(parsed.categories.clarity?.score).toBe(3);
    expect(parsed.adjusted).toEqual(["clarity"]);
    // The input wire is not mutated; the normalized wire has 3 and no internal adjusted field.
    expect((raw.categories as Record<string, { score: number }>).clarity?.score).toBe(4);
    const wire = scoreWire(parsed);
    expect(wire.status).toBe("scored");
    if (wire.status !== "scored") throw new Error("expected scored wire");
    expect(wire.categories.clarity?.score).toBe(3);
    expect(Object.hasOwn(wire, "adjusted")).toBe(false);
    expect(validateScoreResult(wire)).toEqual([]);
    // clarity 3 (lowered) and scope 2: 100 * (3*3 + 1*2) / 16 = 68.75
    expect(total(rubric, parsed)).toBe(68.8);
  });

  test("a low score needs a finding of its own", () => {
    expect(codeOf(() => parseWith(score({ findings: [] })))).toBe("score");
    const low = score({
      findings: [],
      categories: {
        clarity: { score: 2, evidence: "one gap" },
        scope: { score: 4, evidence: "clean" },
      },
    });
    // The contract shape accepts it; the kernel rubric context rejects it (closed parity list).
    expect(validateScoreResult(low)).toEqual([]);
    expect(codeOf(() => parseWith(low))).toBe("score");
  });

  test("a blocking finding needs a relative location", () => {
    const missing = score({
      findings: [
        {
          category: "scope",
          severity: "blocking",
          summary: "unverifiable requirement",
          location: null,
        },
      ],
    });
    expect(codeOf(() => parseWith(missing))).toBe("score");
    expect(validateScoreResult(missing).length).toBeGreaterThan(0);
    const valid = score({
      findings: [
        { category: "scope", severity: "blocking", summary: "unverifiable", location: "spec.md:4" },
      ],
    });
    const parsed = parseScored(valid);
    expect(blockingFindings(parsed)).toHaveLength(1);
    expect(blockingFindings(parsed)[0]?.location).toBe("spec.md:4");
    const nonBlockingNoLocation = score({
      findings: [{ category: "scope", severity: "major", summary: "missing location" }],
    });
    expect(validateScoreResult(nonBlockingNoLocation)).toEqual([]);
    expect(parseScored(nonBlockingNoLocation).findings[0]?.location).toBeNull();
  });

  test("a non-blocking finding location must still be a relative path:line", () => {
    for (const location of ["/etc/passwd:1", "../outside.md:1", "spec.md", "spec.md:0x1"]) {
      const value = score({
        findings: [{ category: "scope", severity: "major", summary: "x", location }],
      });
      expect(codeOf(() => parseWith(value))).toBe("score");
    }
  });

  test("the score must be an integer from 0 to 4 for every category", () => {
    const cases: Array<Record<string, unknown>> = [
      score({
        categories: { clarity: { score: 4.5, evidence: "x" }, scope: { score: 2, evidence: "y" } },
        findings: [{ category: "scope", severity: "major", summary: "x", location: "spec.md:1" }],
      }),
      score({
        categories: { clarity: { score: 5, evidence: "x" }, scope: { score: 2, evidence: "y" } },
        findings: [{ category: "scope", severity: "major", summary: "x", location: "spec.md:1" }],
      }),
      score({
        categories: { clarity: { score: 4, evidence: "" }, scope: { score: 2, evidence: "y" } },
        findings: [{ category: "scope", severity: "major", summary: "x", location: "spec.md:1" }],
      }),
      score({ categories: { clarity: { score: 4, evidence: "x" } }, findings: [] }),
      score({
        categories: {
          clarity: { score: 4, evidence: "x" },
          scope: { score: 2, evidence: "y" },
          extra: { score: 4, evidence: "z" },
        },
        findings: [{ category: "scope", severity: "major", summary: "x", location: "spec.md:1" }],
      }),
      score({ candidate: "candidate/a" }),
      score({ rubric_sha256: "not-a-digest" }),
      score({ schema_version: 2 }),
      score({ extra: true }),
      score({ adjusted: [] }),
      score({
        findings: [{ category: "missing", severity: "major", summary: "x", location: "spec.md:1" }],
      }),
      score({
        findings: [{ category: "scope", severity: "nope", summary: "x", location: "spec.md:1" }],
      }),
      score({
        findings: [
          { category: "scope", severity: "major", summary: "x", location: "not-a-location" },
        ],
      }),
    ];
    for (const value of cases) {
      expect(codeOf(() => parseWith(value))).toBe("score");
    }
  });

  test("shape errors for scored and blocked are rejected", () => {
    const scoredMissingPrerequisite = score();
    delete scoredMissingPrerequisite.prerequisite;
    const scoredMissingCategories = score();
    delete scoredMissingCategories.categories;
    const scoredMissingFindings = score();
    delete scoredMissingFindings.findings;
    const cases: Array<Record<string, unknown>> = [
      scoredMissingPrerequisite,
      score({ prerequisite: "needs a spec" }),
      scoredMissingCategories,
      scoredMissingFindings,
      blockedScore({ prerequisite: "" }),
      blockedScore({ prerequisite: "   " }),
      blockedScore({ prerequisite: null }),
      blockedScore({ categories: {} }),
      blockedScore({ findings: [] }),
      blockedScore({ categories: { clarity: { score: 4, evidence: "x" } } }),
      blockedScore({ findings: [{ category: "clarity", severity: "minor", summary: "x" }] }),
      blockedScore({ status: "blocked", candidate: "bad/candidate" }),
    ];
    const missingPrereq = blockedScore();
    delete missingPrereq.prerequisite;
    cases.push(missingPrereq);
    const missingCandidate = score();
    delete missingCandidate.candidate;
    cases.push(missingCandidate);
    for (const value of cases) {
      expect(validateScoreResult(value).length, JSON.stringify(value)).toBeGreaterThan(0);
      expect(
        codeOf(() => parseWith(value)),
        JSON.stringify(value),
      ).toBe("score");
    }
  });
});

describe("score identity and context", () => {
  test("candidate must match the expected candidate and the opaque pattern", () => {
    expect(codeOf(() => parseWith(score({ candidate: "candidate-b" })))).toBe("score");
    expect(codeOf(() => parseWith(score({ candidate: "" })))).toBe("score");
    expect(codeOf(() => parseWith(score({ candidate: "a".repeat(65) })))).toBe("score");
    expect(codeOf(() => parseWith(score({ candidate: "candidate/with/slash" })))).toBe("score");
    const overlong = "a".repeat(65);
    expect(
      codeOf(() =>
        parseWith(score({ candidate: overlong }), {
          context: { ...expected, expectedCandidate: overlong },
        }),
      ),
    ).toBe("score");
    const slash = "candidate/with/slash";
    expect(
      codeOf(() =>
        parseWith(score({ candidate: slash }), {
          context: { ...expected, expectedCandidate: slash },
        }),
      ),
    ).toBe("score");
    const opaque = score({ candidate: "candidate_A1" });
    expect(
      parseScored(opaque, { context: { ...expected, expectedCandidate: "candidate_A1" } })
        .candidate,
    ).toBe("candidate_A1");
    expect(
      codeOf(() =>
        parseScoreResult(rubric, digest, score(), {
          ...expected,
          expectedCandidate: undefined as unknown as string,
        }),
      ),
    ).toBe("score");
  });

  test("execution, stage, inputs, observed head and rubric digest must match the caller context", () => {
    expect(codeOf(() => parseWith(score({ execution_id: "exec-2" })))).toBe("score");
    expect(codeOf(() => parseWith(score({ stage: "plan-review" })))).toBe("score");
    expect(
      codeOf(() =>
        parseWith(score({ inputs: [{ kind: "spec", id: "spec-2", sha256: "f".repeat(64) }] })),
      ),
    ).toBe("score");
    expect(
      codeOf(() =>
        parseWith(score({ inputs: [{ kind: "plan", id: "spec-1", sha256: ARTIFACT }] })),
      ),
    ).toBe("score");
    // A valid 40-hex SHA that is not the expected head must be refused, not only zeros.
    expect(codeOf(() => parseWith(score({ observed_head_sha: "b".repeat(40) })))).toBe("score");
    expect(codeOf(() => parseWith(score({ observed_head_sha: "0".repeat(40) })))).toBe("score");
    expect(codeOf(() => parseWith(score({ rubric_sha256: "d".repeat(64) })))).toBe("score");
    expect(codeOf(() => parseWith(score({ summary: "" })))).toBe("score");
    // Same inputs in another order are the same input set.
    const second = { kind: "spec", id: "spec-2", sha256: "f".repeat(64) };
    const context = { ...expected, expectedInputs: [INPUT, second] };
    expect(parseScored(score({ inputs: [second, INPUT] }), { context }).inputs).toHaveLength(2);
  });

  test("stage identity mismatch is distinct from rubric-stage phase mismatch", () => {
    const context = { ...expected, expectedStage: "spec-review" as const };
    const planStage = score({ stage: "plan-review", rubric_sha256: digestPlan });
    expect(planStage).toBeDefined();
    expect(
      codeOf(() =>
        parseWith(planStage, {
          context,
          currentRubric: rubricPlan,
          currentDigest: digestPlan,
        }),
      ),
    ).toBe("score");
    expect(
      parseScored(planStage, {
        context: { ...expected, expectedStage: "plan-review" },
        currentRubric: rubricPlan,
        currentDigest: digestPlan,
      }).stage,
    ).toBe("plan-review");
    const rubricMismatch = score();
    expect(
      codeOf(() =>
        parseWith(rubricMismatch, {
          currentRubric: rubricPlan,
          currentDigest: digestPlan,
        }),
      ),
    ).toBe("score");
  });

  test("the rubric digest is supplied by the caller/receipt and never recomputed", () => {
    const storedDigest = "0".repeat(64);
    const raw = score({ rubric_sha256: storedDigest });
    const parsed = parseScoreResult(rubric, storedDigest, raw, expected);
    expect(parsed.rubricSha256).toBe(storedDigest);
  });
});

describe("contract/kernel score parity closed list", () => {
  function expectKernelOnlyReject(
    value: Record<string, unknown>,
    context: ScoreExpectation = expected,
    currentRubric: Rubric = rubric,
    currentDigest: string = digest,
  ): void {
    expect(validateScoreResult(value)).toEqual([]);
    expect(codeOf(() => parseScoreResult(currentRubric, currentDigest, value, context))).toBe(
      "score",
    );
  }

  test("kernel accepts implies the contract validator accepts", () => {
    const accepted: Array<{ value: Record<string, unknown>; context?: ScoreExpectation }> = [
      { value: score() },
      { value: blockedScore() },
      {
        value: score({
          categories: {
            clarity: { score: 4, evidence: "clean" },
            scope: { score: 4, evidence: "clean" },
          },
          findings: [],
        }),
      },
      {
        value: score({
          findings: [{ category: "scope", severity: "major", summary: "no location field" }],
        }),
      },
      {
        value: score({
          candidate: "candidate_A1",
          outputs: [{ kind: "spec", filename: "spec.md" }],
          skills_used: ["patrol-spec-reviewer:spec-review"],
        }),
        context: { ...expected, expectedCandidate: "candidate_A1" },
      },
    ];
    for (const item of accepted) {
      expect(() =>
        parseScoreResult(rubric, digest, item.value, item.context ?? expected),
      ).not.toThrow();
      expect(validateScoreResult(item.value)).toEqual([]);
    }
  });

  test("closed list (i): extra or missing categories", () => {
    expectKernelOnlyReject(
      score({
        categories: {
          clarity: { score: 4, evidence: "clean" },
          scope: { score: 2, evidence: "drops path" },
          extra: { score: 4, evidence: "not in rubric" },
        },
      }),
    );
    expectKernelOnlyReject(
      score({
        categories: { clarity: { score: 4, evidence: "clean" } },
        findings: [],
      }),
    );
  });

  test("closed list (ii): identity claims different from the caller context", () => {
    expectKernelOnlyReject(score({ rubric_sha256: "d".repeat(64) }));
    expectKernelOnlyReject(score({ candidate: "candidate-b" }));
    expectKernelOnlyReject(score({ execution_id: "exec-2" }));
    expectKernelOnlyReject(
      score({ inputs: [{ kind: "spec", id: "spec-2", sha256: "f".repeat(64) }] }),
    );
    expectKernelOnlyReject(score({ observed_head_sha: "b".repeat(40) }));
    expectKernelOnlyReject(score({ observed_head_sha: "0".repeat(40) }));
    expectKernelOnlyReject(
      score({ stage: "plan-review", rubric_sha256: digestPlan }),
      expected,
      rubricPlan,
      digestPlan,
    );
  });

  test("closed list (iii): rubric stage differs from phaseOf(score.stage)", () => {
    expectKernelOnlyReject(score({ rubric_sha256: digestPlan }), expected, rubricPlan, digestPlan);
  });

  test("closed list (iv): invalid relative finding location", () => {
    for (const location of ["/etc/passwd:1", "../outside.md:1", "spec.md", "spec.md:0x1"]) {
      expectKernelOnlyReject(
        score({
          findings: [{ category: "scope", severity: "major", summary: "x", location }],
        }),
      );
    }
  });

  test("closed list (v): score <=2 without a finding in its category", () => {
    expectKernelOnlyReject(
      score({
        categories: {
          clarity: { score: 2, evidence: "one gap" },
          scope: { score: 4, evidence: "clean" },
        },
        findings: [],
      }),
    );
  });

  test("the floor is read from the rubric", () => {
    const parsed = parseScored(
      score({
        categories: {
          clarity: { score: 1, evidence: "one requirement, no test named" },
          scope: { score: 2, evidence: "drops the migration path" },
        },
        findings: [
          {
            category: "clarity",
            severity: "major",
            summary: "no test named",
            location: "spec.md:2",
          },
          { category: "scope", severity: "major", summary: "drops a path", location: "spec.md:12" },
        ],
      }),
    );
    expect(belowFloor(rubric, parsed)).toEqual(["clarity"]);
  });

  test("the half-to-even 56.25 and odd 18.75 rounding vectors", () => {
    const even = parseScored(
      score({
        categories: {
          clarity: { score: 3, evidence: "one gap" },
          scope: { score: 0, evidence: "absent" },
        },
        findings: [
          { category: "clarity", severity: "minor", summary: "gap", location: "spec.md:2" },
          { category: "scope", severity: "major", summary: "absent", location: "spec.md:3" },
        ],
      }),
    );
    expect(total(rubric, even)).toBe(56.2);
    const odd = parseScored(
      score({
        categories: {
          clarity: { score: 1, evidence: "one requirement, no test named" },
          scope: { score: 0, evidence: "absent" },
        },
        findings: [
          { category: "clarity", severity: "major", summary: "no test", location: "spec.md:2" },
          { category: "scope", severity: "major", summary: "absent", location: "spec.md:3" },
        ],
      }),
    );
    expect(total(rubric, odd)).toBe(18.8);
  });
});
