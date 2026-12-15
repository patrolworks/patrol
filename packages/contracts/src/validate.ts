/** Runtime validation of the public contract documents against the versioned JSON Schemas. */

import { EXPECTED_OUTPUTS, type ProducerResult, type ScoreResult } from "./results.ts";
import type { Rubric } from "./rubric.ts";
import { validateWithSchema } from "./schema.ts";
import {
  producerResultSchema,
  rubricSchema,
  scoreResultSchema,
  taskEnvelopeSchema,
} from "./schemas.ts";
import type { TaskEnvelope } from "./task.ts";

export class ContractError extends Error {
  readonly errors: readonly string[];
  readonly code: "schema" | "semantic";

  constructor(errors: readonly string[], code: ContractError["code"] = "schema") {
    super(errors.join("; "));
    this.name = "ContractError";
    this.errors = errors;
    this.code = code;
  }
}

export function validateTaskEnvelope(value: unknown): string[] {
  return validateWithSchema(taskEnvelopeSchema, value);
}

export function validateProducerResult(value: unknown): string[] {
  const errors = validateWithSchema(producerResultSchema, value);
  if (errors.length > 0) return errors;
  return producerSemantics(value as ProducerResult);
}

export function validateScoreResult(value: unknown): string[] {
  const errors = validateWithSchema(scoreResultSchema, value);
  if (errors.length > 0) return errors;
  return scoreSemantics(value as ScoreResult);
}

export function validateRubric(value: unknown): string[] {
  const errors = validateWithSchema(rubricSchema, value);
  if (errors.length > 0) return errors;
  const rubric = value as Rubric;
  const ids = rubric.categories.map((category) => category.id);
  if (new Set(ids).size !== ids.length) {
    errors.push("categories: category ids must be unique");
  }
  for (const field of ["required_sections", "gates"] as const) {
    const items = rubric[field];
    if (Array.isArray(items) && new Set(items).size !== items.length) {
      errors.push(`${field}: items must be unique`);
    }
  }
  return errors;
}

export function assertTaskEnvelope(value: unknown): TaskEnvelope {
  return assertValid(value, validateTaskEnvelope);
}

export function assertProducerResult(value: unknown): ProducerResult {
  return assertValid(value, validateProducerResult);
}

export function assertScoreResult(value: unknown): ScoreResult {
  return assertValid(value, validateScoreResult);
}

export function assertRubric(value: unknown): Rubric {
  return assertValid(value, validateRubric);
}

function assertValid<T>(value: unknown, validate: (input: unknown) => string[]): T {
  const errors = validate(value);
  if (errors.length > 0) throw new ContractError(errors, "schema");
  return value as T;
}

function producerSemantics(result: ProducerResult): string[] {
  const errors: string[] = [];
  if (result.status === "blocked") {
    if (!result.prerequisite) errors.push("prerequisite: blocked needs a concrete prerequisite");
    return errors;
  }
  const expected = EXPECTED_OUTPUTS[result.stage];
  const outputs = result.outputs ?? [];
  const got = outputs.map((output) => `${output.kind}\0${output.filename}`).sort();
  const want = Object.entries(expected)
    .map(([kind, filename]) => `${kind}\0${filename}`)
    .sort();
  if (got.length !== want.length || got.some((item, index) => item !== want[index])) {
    errors.push(`outputs: must be exactly ${JSON.stringify(expected)}`);
  }
  if (result.stage === "plan" && (result.scope ?? []).length === 0) {
    errors.push("scope: plan requires a non-empty scope");
  }
  return errors;
}

function scoreSemantics(result: ScoreResult): string[] {
  const errors: string[] = [];
  if (result.status === "blocked") {
    if (!result.prerequisite) errors.push("prerequisite: blocked needs a concrete prerequisite");
    return errors;
  }
  const categories = result.categories ?? {};
  const findings = result.findings ?? [];
  for (const [index, finding] of findings.entries()) {
    if (!Object.hasOwn(categories, finding.category)) {
      errors.push(
        `findings[${index}].category: unknown category ${JSON.stringify(finding.category)}`,
      );
    }
    if (finding.severity === "blocking" && !finding.location) {
      errors.push(`findings[${index}].location: a blocking finding needs a location`);
    }
  }
  for (const [name, category] of Object.entries(categories)) {
    if (category.score <= 2 && !findings.some((finding) => finding.category === name)) {
      errors.push(`categories.${name}: score ${category.score} needs a finding in that category`);
    }
  }
  return errors;
}
