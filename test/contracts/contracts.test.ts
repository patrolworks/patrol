import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  assertProducerResult,
  assertRubric,
  assertScoreResult,
  assertTaskEnvelope,
  ContractError,
  GATE_IDS,
  type JsonSchema,
  SCHEMAS,
  type SchemaName,
  schemaText,
  validateProducerResult,
  validateRubric,
  validateScoreResult,
  validateTaskEnvelope,
  validateWithSchema,
} from "../../packages/contracts/src/index.ts";

const ROOT = join(import.meta.dir, "../../packages/contracts");

function json<T = unknown>(path: string): T {
  return JSON.parse(readFileSync(join(ROOT, path), "utf8")) as T;
}

describe("versioned JSON Schemas", () => {
  test("committed schema files match the TypeScript source of truth", () => {
    for (const name of Object.keys(SCHEMAS) as SchemaName[]) {
      const committed = readFileSync(join(ROOT, "schemas", name), "utf8");
      expect(committed.endsWith("\n")).toBe(true);
      expect(JSON.parse(committed) as JsonSchema).toEqual(SCHEMAS[name]);
      expect(JSON.parse(schemaText(name)) as JsonSchema).toEqual(SCHEMAS[name]);
      const schema = JSON.parse(committed) as JsonSchema;
      expect(schema.$schema).toBe("https://json-schema.org/draft/2020-12/schema");
      expect(typeof schema.title).toBe("string");
    }
  });

  test("every schema is closed at the root or in every oneOf branch", () => {
    for (const schema of Object.values(SCHEMAS)) {
      if (Array.isArray(schema.oneOf)) {
        expect(schema.oneOf.length).toBeGreaterThan(0);
        for (const item of schema.oneOf) {
          const branch = item as JsonSchema;
          expect(branch.additionalProperties).toBe(false);
        }
      } else {
        expect(schema.additionalProperties).toBe(false);
      }
    }
  });

  test("the ScoreResult schema is a closed oneOf of scored and blocked branches", () => {
    const schema = SCHEMAS["score-result.schema.json"];
    expect(Array.isArray(schema.oneOf)).toBe(true);
    const branches = schema.oneOf as JsonSchema[];
    expect(branches).toHaveLength(2);
    expect((schema.$defs as Record<string, JsonSchema>).input).toBeDefined();
    expect(
      branches.map((branch) => (branch.properties as Record<string, JsonSchema>).status),
    ).toEqual([{ const: "scored" }, { const: "blocked" }]);
  });
});

describe("schema walker oneOf", () => {
  test("requires exactly one branch: none or both is an error", () => {
    const schema: JsonSchema = {
      oneOf: [
        { type: "object", required: ["a"], properties: { a: { type: "string" } } },
        { type: "object", required: ["b"], properties: { b: { type: "string" } } },
      ],
    };
    expect(validateWithSchema(schema, { a: "x" })).toEqual([]);
    expect(validateWithSchema(schema, { b: "y" })).toEqual([]);
    expect(validateWithSchema(schema, {}).length).toBeGreaterThan(0);
    expect(validateWithSchema(schema, { a: "x", b: "y" }).length).toBeGreaterThan(0);
  });

  test("resolves $ref against the root schema inside oneOf branches", () => {
    const schema: JsonSchema = {
      oneOf: [
        {
          type: "object",
          additionalProperties: false,
          required: ["item"],
          properties: { item: { $ref: "#/$defs/item" } },
        },
      ],
      $defs: {
        item: {
          type: "object",
          additionalProperties: false,
          required: ["id"],
          properties: { id: { type: "string" } },
        },
      },
    };
    expect(validateWithSchema(schema, { item: { id: "x" } })).toEqual([]);
    expect(validateWithSchema(schema, { item: {} }).length).toBeGreaterThan(0);
  });
});

describe("valid fixtures", () => {
  test("TaskEnvelope", () => {
    const value = json("fixtures/valid/task-envelope.json");
    expect(validateTaskEnvelope(value)).toEqual([]);
    expect(assertTaskEnvelope(value).candidate).toBe("A");
  });

  test("TaskEnvelope accepts an opaque reviewer candidateId", () => {
    const value = json<Record<string, unknown>>("fixtures/valid/task-envelope.json");
    const opaque = { ...value, candidate: "c-0123456789abcdef" };
    expect(validateTaskEnvelope(opaque)).toEqual([]);
    expect(assertTaskEnvelope(opaque).candidate).toBe("c-0123456789abcdef");
    const empty = { ...value, candidate: "" };
    expect(validateTaskEnvelope(empty).length).toBeGreaterThan(0);
    const long = { ...value, candidate: `${"c-0123456789abcdef"}${"x".repeat(64)}` };
    expect(validateTaskEnvelope(long).length).toBeGreaterThan(0);
  });

  test("ProducerResult", () => {
    const value = json("fixtures/valid/producer-result.json");
    expect(validateProducerResult(value)).toEqual([]);
    expect(assertProducerResult(value).status).toBe("succeeded");
  });

  test("ScoreResult scored", () => {
    const value = json("fixtures/valid/score-result.json");
    expect(validateScoreResult(value)).toEqual([]);
    expect(assertScoreResult(value).candidate).toBe("B");
    expect(assertScoreResult(value).status).toBe("scored");
  });

  test("ScoreResult blocked has no categories/findings keys", () => {
    const value = json<Record<string, unknown>>("fixtures/valid/score-result-blocked.json");
    expect(validateScoreResult(value)).toEqual([]);
    const result = assertScoreResult(value);
    expect(result.status).toBe("blocked");
    expect(result.candidate).toBe("candidate_A1");
    expect(Object.hasOwn(value, "categories")).toBe(false);
    expect(Object.hasOwn(value, "findings")).toBe(false);
  });

  test("ScoreResult scored with 4 + finding is shape-valid (kernel lowers to 3)", () => {
    const value = json("fixtures/valid/score-result-four-with-finding.json");
    expect(validateScoreResult(value)).toEqual([]);
    expect(assertScoreResult(value).status).toBe("scored");
  });

  test("Rubric (patrol.rubric.v1)", () => {
    const value = json("fixtures/valid/rubric.json");
    expect(validateRubric(value)).toEqual([]);
    expect(assertRubric(value).schema).toBe("patrol.rubric.v1");
  });

  test("Rubric defaults (tie_margin, required_sections, max_bytes omitted)", () => {
    const value = json("fixtures/valid/rubric-defaults.json");
    expect(validateRubric(value)).toEqual([]);
    expect(assertRubric(value).schema).toBe("patrol.rubric.v1");
  });
});

test("a score <=2 without a finding is accepted by the contract shape (kernel enforces rubric context)", () => {
  const value = json<Record<string, unknown>>("fixtures/valid/score-result.json");
  value.findings = [];
  (value.categories as Record<string, { score: number; evidence: string }>).tests = {
    score: 2,
    evidence: "missing test",
  };
  expect(validateScoreResult(value)).toEqual([]);
});

test("the canonical gate set has nine ids in the documented order", () => {
  expect([...GATE_IDS]).toEqual([
    "contract_valid",
    "required_sections",
    "requirement_ids",
    "max_size",
    "requirements_covered",
    "tasks_have_tests",
    "patch_applies",
    "required_checks_pass",
    "no_tests_deleted",
  ]);
});

describe("invalid fixtures are refused with the offending key", () => {
  const cases: Array<{
    file: string;
    validate: (value: unknown) => string[];
    assert: (value: unknown) => unknown;
    mention: string;
  }> = [
    {
      file: "task-envelope-unknown-key.json",
      validate: validateTaskEnvelope,
      assert: assertTaskEnvelope,
      mention: "extra",
    },
    {
      file: "task-envelope-bad-sha.json",
      validate: validateTaskEnvelope,
      assert: assertTaskEnvelope,
      mention: "issue.snapshot_sha256",
    },
    {
      file: "task-envelope-bad-candidate.json",
      validate: validateTaskEnvelope,
      assert: assertTaskEnvelope,
      mention: "candidate",
    },
    {
      file: "producer-result-review-stage.json",
      validate: validateProducerResult,
      assert: assertProducerResult,
      mention: "stage",
    },
    {
      file: "producer-result-bad-output.json",
      validate: validateProducerResult,
      assert: assertProducerResult,
      mention: "outputs[0].filename",
    },
    {
      file: "producer-result-blocked-no-prerequisite.json",
      validate: validateProducerResult,
      assert: assertProducerResult,
      mention: "prerequisite",
    },
    {
      file: "score-result-range.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "categories.correctness.score",
    },
    {
      file: "score-result-blocking-location.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "findings[0].location",
    },
    {
      file: "score-result-scored-prerequisite-nonnull.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "prerequisite",
    },
    {
      file: "score-result-scored-missing-prerequisite.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "prerequisite",
    },
    {
      file: "score-result-scored-missing-categories.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "categories",
    },
    {
      file: "score-result-scored-missing-findings.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "findings",
    },
    {
      file: "score-result-blocked-missing-prerequisite.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "prerequisite",
    },
    {
      file: "score-result-blocked-empty-prerequisite.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "prerequisite",
    },
    {
      file: "score-result-blocked-categories-empty.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "categories",
    },
    {
      file: "score-result-blocked-categories-nonempty.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "categories",
    },
    {
      file: "score-result-blocked-findings-empty.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "findings",
    },
    {
      file: "score-result-blocked-findings-nonempty.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "findings",
    },
    {
      file: "score-result-bad-candidate.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "candidate",
    },
    {
      file: "score-result-unknown-key.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "extra",
    },
    {
      file: "score-result-adjusted.json",
      validate: validateScoreResult,
      assert: assertScoreResult,
      mention: "adjusted",
    },
    {
      file: "rubric-unknown-key.json",
      validate: validateRubric,
      assert: assertRubric,
      mention: "unexpected",
    },
    {
      file: "rubric-anchors.json",
      validate: validateRubric,
      assert: assertRubric,
      mention: "anchors",
    },
    {
      file: "rubric-duplicate-category.json",
      validate: validateRubric,
      assert: assertRubric,
      mention: "categories",
    },
    {
      file: "rubric-single-category.json",
      validate: validateRubric,
      assert: assertRubric,
      mention: "categories",
    },
  ];

  for (const item of cases) {
    test(item.file, () => {
      const value = json(`fixtures/invalid/${item.file}`);
      const errors = item.validate(value);
      expect(errors.length).toBeGreaterThan(0);
      expect(errors.join("; ")).toContain(item.mention);
      expect(() => item.assert(value)).toThrow(ContractError);
    });
  }
});

test("invalid fixtures are not silently accepted by an unrelated validator", () => {
  const invalidTask = json("fixtures/invalid/task-envelope-unknown-key.json");
  expect(validateTaskEnvelope(invalidTask).length).toBeGreaterThan(0);
  expect(validateProducerResult(json("fixtures/valid/producer-result.json"))).toEqual([]);
});
