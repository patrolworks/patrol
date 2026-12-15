import { describe, expect, test } from "bun:test";
import { parseRubric, RUBRIC_SCHEMA, rubricSha256 } from "../../packages/kernel/src/rubrics.ts";
import {
  belowFloor,
  blockingFindings,
  parseScoreResult,
  SCORE_SCHEMA,
  ScoreError,
  total,
} from "../../packages/kernel/src/scoring.ts";

const rubric = parseRubric({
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
});
const digest = rubricSha256(rubric);

function score(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: SCORE_SCHEMA,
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

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof ScoreError ? error.code : "other";
  }
  return "none";
}

describe("patrol.score.v1", () => {
  test("a score is validated against the rubric it answers", () => {
    const parsed = parseScoreResult(rubric, digest, score());
    expect(parsed.candidate).toBe("candidate-a");
    expect(parsed.rubricSha256).toBe(digest);
    expect(parsed.categories.clarity?.score).toBe(4);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.adjusted).toEqual([]);
  });

  test("the total is the weighted formula, rounded to one decimal", () => {
    // weights 3 and 1, scores 4 and 2: 100 * (3*4 + 1*2) / (4 * 4) = 87.5
    expect(total(rubric, parseScoreResult(rubric, digest, score()))).toBe(87.5);
    const perfect = parseScoreResult(
      rubric,
      digest,
      score({
        categories: {
          clarity: { score: 4, evidence: "clean" },
          scope: { score: 4, evidence: "clean" },
        },
        findings: [],
      }),
    );
    expect(total(rubric, perfect)).toBe(100);
    const zero = parseScoreResult(
      rubric,
      digest,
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

  test("a score of four with a finding is lowered to three", () => {
    const parsed = parseScoreResult(
      rubric,
      digest,
      score({
        findings: [
          {
            category: "clarity",
            severity: "minor",
            summary: "one vague line",
            location: "spec.md:3",
          },
          { category: "scope", severity: "major", summary: "drops a path", location: "spec.md:12" },
        ],
      }),
    );
    expect(parsed.categories.clarity?.score).toBe(3);
    expect(parsed.adjusted).toEqual(["clarity"]);
    // clarity 3 (lowered) and scope 2: 100 * (3*3 + 1*2) / 16 = 68.75
    expect(total(rubric, parsed)).toBe(68.8);
  });

  test("a low score needs a finding of its own", () => {
    const withoutFinding = score({ findings: [] });
    expect(codeOf(() => parseScoreResult(rubric, digest, withoutFinding))).toBe("score");
  });

  test("a blocking finding needs a location", () => {
    const blocking = score({
      findings: [
        {
          category: "clarity",
          severity: "blocking",
          summary: "unverifiable requirement",
          location: null,
        },
        { category: "scope", severity: "major", summary: "drops a path", location: "spec.md:12" },
      ],
    });
    expect(codeOf(() => parseScoreResult(rubric, digest, blocking))).toBe("score");
    const blocked = parseScoreResult(
      rubric,
      digest,
      score({
        findings: [
          {
            category: "clarity",
            severity: "blocking",
            summary: "unverifiable",
            location: "spec.md:4",
          },
          { category: "scope", severity: "major", summary: "drops a path", location: "spec.md:12" },
        ],
      }),
    );
    expect(blockingFindings(blocked)).toHaveLength(1);
    expect(blockingFindings(blocked)[0]?.location).toBe("spec.md:4");
  });

  test("the score must be an integer from 0 to 4 for every category", () => {
    const cases: Array<Record<string, unknown>> = [
      score({
        categories: { clarity: { score: 4.5, evidence: "x" }, scope: { score: 2, evidence: "y" } },
      }),
      score({
        categories: { clarity: { score: 5, evidence: "x" }, scope: { score: 2, evidence: "y" } },
      }),
      score({
        categories: { clarity: { score: 4, evidence: "" }, scope: { score: 2, evidence: "y" } },
      }),
      score({ categories: { clarity: { score: 4, evidence: "x" } } }),
      score({
        categories: {
          clarity: { score: 4, evidence: "x" },
          scope: { score: 2, evidence: "y" },
          extra: { score: 4, evidence: "z" },
        },
      }),
      score({ candidate: "" }),
      score({ rubric_sha256: "0".repeat(64) }),
      score({ schema: "patrol.score.v2" }),
      score({ extra: true }),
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
      expect(codeOf(() => parseScoreResult(rubric, digest, value))).toBe("score");
    }
  });

  test("a score for another candidate is refused", () => {
    expect(codeOf(() => parseScoreResult(rubric, digest, score(), "candidate-b"))).toBe("score");
    expect(() => parseScoreResult(rubric, digest, score(), "candidate-a")).not.toThrow();
  });

  test("the total rounds half to even at the first decimal with exact integer arithmetic", () => {
    // weights 3 and 1, scores 3 and 0: exactly 56.25 — the even floor wins, so the result is 56.2.
    const parsed = parseScoreResult(
      rubric,
      digest,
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
    expect(total(rubric, parsed)).toBe(56.2);
  });

  test("an odd tenth tie rounds up: 18.75 becomes 18.8", () => {
    // weights 3 and 1, scores 1 and 0: points 3, denominator 16, 1000*3/16 = 187.5 -> q=187 odd -> 188/10.
    const parsed = parseScoreResult(
      rubric,
      digest,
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
    expect(total(rubric, parsed)).toBe(18.8);
  });

  test("a finding location must be a relative path inside the artifact", () => {
    for (const location of ["/etc/passwd:1", "../outside.md:1", "spec.md", "spec.md:0x1"]) {
      const value = score({
        findings: [{ category: "scope", severity: "major", summary: "x", location }],
      });
      expect(codeOf(() => parseScoreResult(rubric, digest, value))).toBe("score");
    }
  });

  test("the floor is read from the rubric", () => {
    const parsed = parseScoreResult(
      rubric,
      digest,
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
});
