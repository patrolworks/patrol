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

  test("every schema refuses unknown keys at the root", () => {
    for (const schema of Object.values(SCHEMAS)) {
      expect(schema.additionalProperties).toBe(false);
    }
  });
});

describe("valid fixtures", () => {
  test("TaskEnvelope", () => {
    const value = json("fixtures/valid/task-envelope.json");
    expect(validateTaskEnvelope(value)).toEqual([]);
    expect(assertTaskEnvelope(value).candidate).toBe("A");
  });

  test("ProducerResult", () => {
    const value = json("fixtures/valid/producer-result.json");
    expect(validateProducerResult(value)).toEqual([]);
    expect(assertProducerResult(value).status).toBe("succeeded");
  });

  test("ScoreResult", () => {
    const value = json("fixtures/valid/score-result.json");
    expect(validateScoreResult(value)).toEqual([]);
    expect(assertScoreResult(value).candidate).toBe("B");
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
