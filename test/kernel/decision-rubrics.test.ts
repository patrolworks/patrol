import { describe, expect, test } from "bun:test";
import {
  categoryById,
  parseRubric,
  RUBRIC_SCHEMA,
  type Rubric,
  RubricError,
  rubricSha256,
  totalWeight,
} from "../../packages/kernel/src/rubrics.ts";

export const specRubric: Record<string, unknown> = {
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
  gates: ["required_sections", "requirement_ids", "max_size"],
  threshold: 70,
  tie_margin: 5,
  required_sections: ["Goal", "Requirements", "Acceptance"],
  max_bytes: 4096,
};

function withChange(change: (value: Record<string, unknown>) => void): Record<string, unknown> {
  const copy = JSON.parse(JSON.stringify(specRubric)) as Record<string, unknown>;
  change(copy);
  return copy;
}

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof RubricError ? error.code : "other";
  }
  return "none";
}

describe("patrol.rubric.v1", () => {
  test("a rubric is parsed strictly and normalised", () => {
    const rubric = parseRubric(specRubric);
    expect(rubric.stage).toBe("Spec");
    expect(rubric.categories.map((category) => category.id)).toEqual(["clarity", "scope"]);
    expect(rubric.requiredSections).toEqual(["goal", "requirements", "acceptance"]);
    expect(rubric.tieMargin).toBe(5);
    expect(totalWeight(rubric)).toBe(4);
    expect(categoryById(rubric, "scope").weight).toBe(1);
  });

  test("the digest is stable and follows the content", () => {
    const rubric = parseRubric(specRubric);
    expect(rubricSha256(rubric)).toBe(rubricSha256(parseRubric(specRubric)));
    expect(rubricSha256(rubric)).toHaveLength(64);
    const heavier = parseRubric(
      withChange((value) => {
        const first = (value.categories as Array<Record<string, unknown>>)[0];
        if (first !== undefined) first.weight = 5;
      }),
    );
    expect(rubricSha256(heavier)).not.toBe(rubricSha256(rubric));
    // The digest does not depend on the order the categories are written in.
    const reordered = parseRubric(
      withChange((value) => {
        value.categories = [...(value.categories as Array<Record<string, unknown>>)].reverse();
      }),
    );
    expect(rubricSha256(reordered)).toBe(rubricSha256(rubric));
  });

  test("a malformed rubric is refused", () => {
    const cases: Array<Record<string, unknown>> = [
      withChange((value) => {
        value.extra = true;
      }),
      withChange((value) => {
        delete value.threshold;
      }),
      withChange((value) => {
        value.schema = "patrol.rubric.v2";
      }),
      withChange((value) => {
        value.stage = "Deploy";
      }),
      withChange((value) => {
        value.categories = [(value.categories as unknown[])[0]];
      }),
      withChange((value) => {
        const categories = value.categories as Array<Record<string, unknown>>;
        const second = categories[1];
        const first = categories[0];
        if (second !== undefined && first !== undefined) second.id = first.id;
      }),
      withChange((value) => {
        const first = (value.categories as Array<Record<string, unknown>>)[0];
        if (first !== undefined) first.weight = 0;
      }),
      withChange((value) => {
        const first = (value.categories as Array<Record<string, unknown>>)[0];
        if (first !== undefined) first.floor = 5;
      }),
      withChange((value) => {
        value.threshold = 101;
      }),
      withChange((value) => {
        value.gates = ["no_such_gate"];
      }),
      withChange((value) => {
        value.gates = ["max_size", "max_size"];
      }),
      withChange((value) => {
        value.max_bytes = 0;
      }),
      withChange((value) => {
        value.required_sections = ["Goal", "goal"];
      }),
      withChange((value) => {
        value.categories = [
          { ...(value.categories as Array<Record<string, unknown>>)[0], extra: 1 },
        ];
      }),
    ];
    for (const value of cases) {
      expect(codeOf(() => parseRubric(value))).toBe("rubric");
    }
  });

  test("a parsed rubric is a copy the caller cannot change through the input", () => {
    const input = JSON.parse(JSON.stringify(specRubric)) as Record<string, unknown>;
    const rubric: Rubric = parseRubric(input);
    ((input.categories as Array<Record<string, unknown>>)[0] as Record<string, unknown>).weight = 9;
    expect(rubric.categories[0]?.weight).toBe(3);
    expect(() => categoryById(rubric, "absent")).toThrow(RubricError);
  });
});
