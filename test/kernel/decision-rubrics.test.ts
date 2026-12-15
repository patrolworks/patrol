import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  GATE_IDS as CONTRACT_GATE_IDS,
  validateRubric,
} from "../../packages/contracts/src/index.ts";
import {
  categoryById,
  GATE_IDS as KERNEL_GATE_IDS,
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

const RUBRICS_DIR = join(import.meta.dir, "../fixtures/r2.0a1/rubrics");

function withChange(change: (value: Record<string, unknown>) => void): Record<string, unknown> {
  const copy = JSON.parse(JSON.stringify(specRubric)) as Record<string, unknown>;
  change(copy);
  return copy;
}

function firstCategory(value: Record<string, unknown>): Record<string, unknown> {
  const categories = value.categories as Array<Record<string, unknown>>;
  const first = categories[0];
  if (first === undefined) throw new Error("fixture has no first category");
  return first;
}

function minimalRubric(): Record<string, unknown> {
  const value = JSON.parse(JSON.stringify(specRubric)) as Record<string, unknown>;
  delete value.tie_margin;
  delete value.required_sections;
  delete value.max_bytes;
  return value;
}

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof RubricError ? error.code : "other";
  }
  return "none";
}

function yamlRubric(name: "spec" | "plan" | "build"): Record<string, unknown> {
  return Bun.YAML.parse(readFileSync(join(RUBRICS_DIR, `${name}.yaml`), "utf8")) as Record<
    string,
    unknown
  >;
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

  test("tie_margin, required_sections and max_bytes default when omitted", () => {
    const rubric = parseRubric(minimalRubric());
    expect(rubric.tieMargin).toBe(0);
    expect(rubric.requiredSections).toEqual([]);
    expect(rubric.maxBytes).toBeNull();
    expect(validateRubric(minimalRubric())).toEqual([]);
  });

  test("the canonical digest is stable, normalized and treats omitted defaults as explicit", () => {
    const rubric = parseRubric(specRubric);
    expect(rubricSha256(rubric)).toBe(rubricSha256(parseRubric(specRubric)));
    expect(rubricSha256(rubric)).toHaveLength(64);
    const heavier = parseRubric(
      withChange((value) => {
        firstCategory(value).weight = 5;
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
    // Sections are lowercased, trimmed and sorted in the canonical object.
    const sectionOrderA = withChange((value) => {
      value.required_sections = ["Goal", "Requirements", "Acceptance"];
    });
    const sectionOrderB = withChange((value) => {
      value.required_sections = ["  acceptance  ", "GOAL", "requirements"];
    });
    expect(rubricSha256(parseRubric(sectionOrderA))).toBe(rubricSha256(parseRubric(sectionOrderB)));
    // Omitting a default and writing the default explicitly produce the same normalized digest.
    const omitted = minimalRubric();
    const explicit = minimalRubric();
    explicit.tie_margin = 0;
    explicit.required_sections = [];
    explicit.max_bytes = null;
    expect(validateRubric(explicit)).toEqual([]);
    expect(rubricSha256(parseRubric(omitted))).toBe(rubricSha256(parseRubric(explicit)));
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
        firstCategory(value).weight = 0;
      }),
      withChange((value) => {
        firstCategory(value).floor = 5;
      }),
      withChange((value) => {
        firstCategory(value).id = "Clarity";
      }),
      withChange((value) => {
        firstCategory(value).id = "a";
      }),
      withChange((value) => {
        firstCategory(value).question = "           ";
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
        value.tie_margin = null;
      }),
      withChange((value) => {
        value.tie_margin = -1;
      }),
      withChange((value) => {
        value.tie_margin = 21;
      }),
      withChange((value) => {
        value.required_sections = null;
      }),
      withChange((value) => {
        value.required_sections = "Goal";
      }),
      withChange((value) => {
        value.required_sections = ["   "];
      }),
      withChange((value) => {
        value.required_sections = ["Goal", " goal "];
      }),
      withChange((value) => {
        value.max_bytes = 0;
      }),
      withChange((value) => {
        value.max_bytes = "1";
      }),
      withChange((value) => {
        value.max_bytes = Number.MAX_SAFE_INTEGER + 1;
      }),
      withChange((value) => {
        firstCategory(value).anchors = { "4": "concrete evidence" };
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

  test("category ids allow digits while keeping the shared pattern", () => {
    const valid = withChange((value) => {
      firstCategory(value).id = "a1";
    });
    expect(validateRubric(valid)).toEqual([]);
    expect(parseRubric(valid).categories[0]?.id).toBe("a1");
  });

  test("the canonical gate set has nine ids in the same order in contracts and kernel", () => {
    expect([...CONTRACT_GATE_IDS]).toEqual([...CANONICAL_GATES]);
    expect([...KERNEL_GATE_IDS]).toEqual([...CANONICAL_GATES]);
    expect(new Set(CONTRACT_GATE_IDS).size).toBe(9);
  });

  test("the three copied rubric files parse on both sides with their defaults", () => {
    for (const name of ["spec", "plan", "build"] as const) {
      const raw = yamlRubric(name);
      expect(validateRubric(raw), name).toEqual([]);
      expect(() => parseRubric(raw), name).not.toThrow();
      expect(parseRubric(raw).tieMargin, name).toBe(0);
    }
    const spec = parseRubric(yamlRubric("spec"));
    expect(spec.requiredSections).toEqual(["goal", "requirements", "out of scope", "acceptance"]);
    expect(spec.maxBytes).toBe(200000);

    const plan = parseRubric(yamlRubric("plan"));
    expect(plan.requiredSections).toEqual([]);
    expect(plan.maxBytes).toBe(300000);

    const build = parseRubric(yamlRubric("build"));
    expect(build.requiredSections).toEqual([]);
    expect(build.maxBytes).toBeNull();
  });

  test("contract/kernel rubric parity has exactly the closed normalization list", () => {
    const kernelOnlyReject = [
      withChange((value) => {
        value.required_sections = ["Goal", " goal "];
      }),
      withChange((value) => {
        value.required_sections = ["   "];
      }),
      withChange((value) => {
        firstCategory(value).question = "  1234567  ";
      }),
    ];
    for (const value of kernelOnlyReject) {
      expect(validateRubric(value)).toEqual([]);
      expect(() => parseRubric(value)).toThrow(RubricError);
    }

    // Outside the closed list, kernel acceptance implies contract acceptance.
    const accepted = [
      minimalRubric(),
      (() => {
        const value = minimalRubric();
        value.tie_margin = 0;
        value.required_sections = [];
        value.max_bytes = null;
        return value;
      })(),
      withChange((value) => {
        firstCategory(value).id = "a1";
      }),
      withChange((value) => {
        value.max_bytes = Number.MAX_SAFE_INTEGER;
      }),
      withChange((value) => {
        value.tie_margin = 20;
        value.threshold = 100;
        firstCategory(value).weight = 10;
        firstCategory(value).floor = 4;
      }),
      withChange((value) => {
        firstCategory(value).question = "  1234567890  ";
      }),
      withChange((value) => {
        value.gates = [...CANONICAL_GATES];
      }),
      withChange((value) => {
        value.required_sections = ["  Goal  ", "REQUIREMENTS"];
      }),
    ];
    for (const value of accepted) {
      expect(() => parseRubric(value)).not.toThrow();
      expect(validateRubric(value)).toEqual([]);
    }
    const trimmedQuestion = withChange((value) => {
      firstCategory(value).question = "  1234567890  ";
    });
    expect(parseRubric(trimmedQuestion).categories[0]?.question).toBe("1234567890");

    const bothReject = [
      withChange((value) => {
        firstCategory(value).anchors = { "4": "concrete evidence" };
      }),
      withChange((value) => {
        value.max_bytes = Number.MAX_SAFE_INTEGER + 1;
      }),
      withChange((value) => {
        value.tie_margin = null;
      }),
      withChange((value) => {
        value.required_sections = null;
      }),
      withChange((value) => {
        value.gates = ["max_size", "max_size"];
      }),
      withChange((value) => {
        value.required_sections = ["Goal", "Goal"];
      }),
      withChange((value) => {
        firstCategory(value).question = "too short";
      }),
    ];
    for (const value of bothReject) {
      expect(validateRubric(value).length).toBeGreaterThan(0);
      expect(() => parseRubric(value)).toThrow(RubricError);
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
