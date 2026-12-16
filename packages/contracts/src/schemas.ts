/** Versioned JSON Schemas (draft 2020-12) for the public contracts; the JSON files are generated from here. */

import { MAX_RESULT_BYTES } from "./results.ts";
import { GATE_IDS, RUBRIC_SCHEMA } from "./rubric.ts";
import type { JsonSchema } from "./schema.ts";
import { PHASES, REVIEW_STAGES, STAGES } from "./stages.ts";

const DRAFT = "https://json-schema.org/draft/2020-12/schema";
const SHA256 = "^[0-9a-f]{64}$";
const GIT_SHA = "^[0-9a-f]{40}$";
const FILENAME = "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$";
const CATEGORY_ID = "^[a-z][a-z0-9_]{1,30}$";

const inputRef: JsonSchema = {
  type: "object",
  additionalProperties: false,
  required: ["kind", "id", "sha256"],
  properties: {
    kind: { type: "string", minLength: 1 },
    id: { type: "string", minLength: 1 },
    sha256: { type: "string", pattern: SHA256 },
  },
};

const outputRef: JsonSchema = {
  type: "object",
  additionalProperties: false,
  required: ["kind", "filename"],
  properties: {
    kind: { type: "string", minLength: 1 },
    filename: { type: "string", pattern: FILENAME },
  },
};

const nullableString: JsonSchema = {
  anyOf: [{ type: "string", minLength: 1 }, { type: "null" }],
};

const resultProperties: Record<string, JsonSchema> = {
  schema_version: { const: 1 },
  execution_id: { type: "string", minLength: 1 },
  stage: { type: "string", enum: [...STAGES] },
  summary: { type: "string", minLength: 1 },
  observed_head_sha: { type: "string", pattern: GIT_SHA },
  inputs: { type: "array", items: { $ref: "#/$defs/input" } },
  outputs: { type: "array", items: { $ref: "#/$defs/output" } },
  prerequisite: nullableString,
  skills_used: { type: "array", items: { type: "string" } },
};

const resultRequired = [
  "schema_version",
  "execution_id",
  "stage",
  "summary",
  "observed_head_sha",
  "inputs",
];

export const taskEnvelopeSchema: JsonSchema = {
  $schema: DRAFT,
  $id: "https://patrolworks.dev/contracts/task-1.schema.json",
  title: "TaskEnvelope",
  type: "object",
  additionalProperties: false,
  required: [
    "schema_version",
    "execution_id",
    "card_id",
    "generation",
    "stage",
    "attempt",
    "candidate",
    "issue",
    "repository",
    "profile",
    "inputs",
    "feedback",
    "limits",
  ],
  properties: {
    schema_version: { const: 1 },
    execution_id: { type: "string", minLength: 1 },
    card_id: { type: "string", minLength: 1 },
    generation: { type: "integer", minimum: 0 },
    stage: { type: "string", enum: [...STAGES] },
    attempt: { type: "integer", minimum: 1 },
    candidate: { type: "string", pattern: "^[A-Za-z0-9_-]{1,64}$" },
    issue: { $ref: "#/$defs/issue" },
    repository: { $ref: "#/$defs/repository" },
    profile: { $ref: "#/$defs/profile" },
    inputs: { type: "array", items: { $ref: "#/$defs/input" } },
    feedback: { type: "array", items: { type: "string" } },
    limits: { $ref: "#/$defs/limits" },
  },
  $defs: {
    input: inputRef,
    issue: {
      type: "object",
      additionalProperties: false,
      required: ["number", "snapshot_sha256"],
      properties: {
        number: { type: "integer", minimum: 1 },
        snapshot_sha256: { type: "string", pattern: SHA256 },
      },
    },
    repository: {
      type: "object",
      additionalProperties: false,
      required: ["base_sha", "expected_head_sha"],
      properties: {
        base_sha: { type: "string", pattern: GIT_SHA },
        expected_head_sha: { type: "string", pattern: GIT_SHA },
      },
    },
    profile: {
      type: "object",
      additionalProperties: false,
      required: ["name", "sha256"],
      properties: {
        name: { type: "string", minLength: 1 },
        sha256: { type: "string", pattern: SHA256 },
      },
    },
    limits: {
      type: "object",
      additionalProperties: false,
      required: ["deadline_seconds"],
      properties: {
        deadline_seconds: { type: "integer", minimum: 1 },
      },
    },
  },
};

export const producerResultSchema: JsonSchema = {
  $schema: DRAFT,
  $id: "https://patrolworks.dev/contracts/producer-result-1.schema.json",
  title: "ProducerResult",
  type: "object",
  additionalProperties: false,
  required: [...resultRequired, "status"],
  properties: {
    ...resultProperties,
    stage: { type: "string", enum: ["spec", "plan", "build"] },
    status: { type: "string", enum: ["succeeded", "blocked"] },
    scope: { type: "array", items: { type: "string", minLength: 1 } },
  },
  $defs: {
    input: inputRef,
    output: outputRef,
  },
};

const scoreCommonProperties: Record<string, JsonSchema> = {
  schema_version: { const: 1 },
  execution_id: { type: "string", minLength: 1 },
  stage: { type: "string", enum: [...REVIEW_STAGES] },
  summary: { type: "string", minLength: 1 },
  observed_head_sha: { type: "string", pattern: GIT_SHA },
  inputs: { type: "array", items: { $ref: "#/$defs/input" } },
  outputs: { type: "array", items: { $ref: "#/$defs/output" } },
  skills_used: { type: "array", items: { type: "string" } },
  candidate: { type: "string", pattern: "^[A-Za-z0-9_-]{1,64}$" },
  rubric_sha256: { type: "string", pattern: SHA256 },
};

const scoreCommonRequired = [
  "schema_version",
  "execution_id",
  "stage",
  "summary",
  "observed_head_sha",
  "inputs",
  "status",
  "candidate",
  "rubric_sha256",
];

const scoredScoreResultSchema: JsonSchema = {
  type: "object",
  additionalProperties: false,
  required: [...scoreCommonRequired, "prerequisite", "categories", "findings"],
  properties: {
    ...scoreCommonProperties,
    prerequisite: { type: "null" },
    status: { const: "scored" },
    categories: {
      type: "object",
      propertyNames: { type: "string", pattern: CATEGORY_ID },
      additionalProperties: {
        type: "object",
        additionalProperties: false,
        required: ["score", "evidence"],
        properties: {
          score: { type: "integer", minimum: 0, maximum: 4 },
          evidence: { type: "string", minLength: 1 },
        },
      },
    },
    findings: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["severity", "category", "summary"],
        properties: {
          severity: { type: "string", enum: ["blocking", "major", "minor"] },
          category: { type: "string", minLength: 1 },
          summary: { type: "string", minLength: 1 },
          location: nullableString,
        },
      },
    },
  },
};

const blockedScoreResultSchema: JsonSchema = {
  type: "object",
  additionalProperties: false,
  required: [...scoreCommonRequired, "prerequisite"],
  properties: {
    ...scoreCommonProperties,
    prerequisite: { type: "string", minLength: 1, pattern: "\\S" },
    status: { const: "blocked" },
  },
};

export const scoreResultSchema: JsonSchema = {
  $schema: DRAFT,
  $id: "https://patrolworks.dev/contracts/score-result-1.schema.json",
  title: "ScoreResult",
  type: "object",
  oneOf: [scoredScoreResultSchema, blockedScoreResultSchema],
  $defs: {
    input: inputRef,
    output: outputRef,
  },
};

export const rubricSchema: JsonSchema = {
  $schema: DRAFT,
  $id: "https://patrolworks.dev/contracts/rubric-1.schema.json",
  title: "Rubric",
  type: "object",
  additionalProperties: false,
  required: ["schema", "stage", "threshold", "gates", "categories"],
  properties: {
    schema: { const: RUBRIC_SCHEMA },
    stage: { type: "string", enum: [...PHASES] },
    threshold: { type: "number", minimum: 0, maximum: 100 },
    tie_margin: { type: "number", minimum: 0, maximum: 20 },
    max_bytes: {
      anyOf: [{ type: "integer", minimum: 1, maximum: 9007199254740991 }, { type: "null" }],
    },
    required_sections: { type: "array", items: { type: "string", minLength: 1 } },
    gates: {
      type: "array",
      items: { type: "string", enum: [...GATE_IDS] },
    },
    categories: {
      type: "array",
      minItems: 2,
      items: {
        type: "object",
        additionalProperties: false,
        required: ["id", "weight", "floor", "question"],
        properties: {
          id: { type: "string", pattern: CATEGORY_ID },
          weight: { type: "integer", minimum: 1, maximum: 10 },
          floor: { type: "integer", minimum: 0, maximum: 4 },
          question: { type: "string", minLength: 10 },
        },
      },
    },
  },
};

export const SCHEMAS = {
  "task.schema.json": taskEnvelopeSchema,
  "producer-result.schema.json": producerResultSchema,
  "score-result.schema.json": scoreResultSchema,
  "rubric.schema.json": rubricSchema,
} as const;

export type SchemaName = keyof typeof SCHEMAS;

/** Deterministic serialized form of one schema file (stable key order, two-space indent, trailing newline). */
export function schemaText(name: SchemaName): string {
  return `${JSON.stringify(SCHEMAS[name], null, 2)}\n`;
}

export { MAX_RESULT_BYTES };
