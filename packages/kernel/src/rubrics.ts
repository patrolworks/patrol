import { createHash } from "node:crypto";

/** Versioned rubrics: what a reviewer scores, and what the controller checks for itself. */
export const RUBRIC_SCHEMA = "patrol.rubric.v1";

export const GATE_IDS = [
  "required_sections",
  "requirement_ids",
  "max_size",
  "patch_applies",
  "required_checks_pass",
  "no_tests_deleted",
] as const;
export type GateId = (typeof GATE_IDS)[number];

export const STAGES = ["Spec", "Plan", "Build"] as const;
export type Stage = (typeof STAGES)[number];

export const SCORE_ANCHORS: Readonly<Record<number, string>> = {
  0: "absent or wrong",
  1: "attempted with serious flaws",
  2: "acceptable, with a major flaw that needs fixing",
  3: "good, with at least one minor finding you name",
  4: "no finding at all, with concrete evidence (file:line, a test or a quote)",
};

export class RubricError extends Error {
  readonly code = "rubric";

  constructor(message: string) {
    super(message);
    this.name = "RubricError";
  }
}

export interface RubricCategory {
  id: string;
  weight: number;
  floor: number;
  question: string;
}

export interface Rubric {
  schema: typeof RUBRIC_SCHEMA;
  stage: Stage;
  categories: RubricCategory[];
  gates: GateId[];
  threshold: number;
  tieMargin: number;
  requiredSections: string[];
  maxBytes: number | null;
}

const CATEGORY_ID = /^[a-z][a-z_]{1,30}$/;
const RUBRIC_KEYS = [
  "schema",
  "stage",
  "categories",
  "gates",
  "threshold",
  "tie_margin",
  "required_sections",
  "max_bytes",
] as const;
const CATEGORY_KEYS = ["id", "weight", "floor", "question"] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(record: Record<string, unknown>, keys: readonly string[], where: string): void {
  for (const key of Object.keys(record)) {
    if (!keys.includes(key)) throw new RubricError(`${where}: unknown field ${key}`);
  }
  for (const key of keys) {
    if (!(key in record)) throw new RubricError(`${where}: missing field ${key}`);
  }
}

function integer(value: unknown, where: string, minimum: number, maximum: number): number {
  if (!Number.isInteger(value) || (value as number) < minimum || (value as number) > maximum) {
    throw new RubricError(`${where}: must be an integer between ${minimum} and ${maximum}`);
  }
  return value as number;
}

function number(value: unknown, where: string, minimum: number, maximum: number): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < minimum || value > maximum) {
    throw new RubricError(`${where}: must be a number between ${minimum} and ${maximum}`);
  }
  return value;
}

function text(value: unknown, where: string, minimum: number): string {
  if (typeof value !== "string" || value.trim().length < minimum) {
    throw new RubricError(`${where}: must be a string of at least ${minimum} characters`);
  }
  return value.trim();
}

function parseCategory(value: unknown, where: string): RubricCategory {
  if (!isRecord(value)) throw new RubricError(`${where}: a category must be an object`);
  exactKeys(value, CATEGORY_KEYS, where);
  const id = text(value.id, `${where}.id`, 2);
  if (!CATEGORY_ID.test(id)) throw new RubricError(`${where}.id: must look like a category name`);
  return {
    id,
    weight: integer(value.weight, `${where}.weight`, 1, 10),
    floor: integer(value.floor, `${where}.floor`, 0, 4),
    question: text(value.question, `${where}.question`, 10),
  };
}

/**
 * Strict validation of one rubric: `required_sections`, `tie_margin` and `max_bytes` are **required** keys today
 * (`max_bytes` may be `null`), because a rubric without them would be scored against defaults nobody wrote down.
 * Unknown fields, duplicate categories, fewer than two categories,
 * a threshold outside 0–100 and gates the kernel does not know are all refused: a rubric is data another
 * process will be scored against, so it cannot be silently widened.
 */
export function parseRubric(value: unknown): Rubric {
  if (!isRecord(value)) throw new RubricError("rubric: must be an object");
  exactKeys(value, RUBRIC_KEYS, "rubric");
  if (value.schema !== RUBRIC_SCHEMA)
    throw new RubricError(`rubric.schema: must be ${RUBRIC_SCHEMA}`);
  if (!(STAGES as readonly string[]).includes(value.stage as string)) {
    throw new RubricError("rubric.stage: must be Spec, Plan or Build");
  }
  if (!Array.isArray(value.categories)) throw new RubricError("rubric.categories: must be a list");
  const categories = value.categories.map((category, index) =>
    parseCategory(category, `rubric.categories[${index}]`),
  );
  if (categories.length < 2) throw new RubricError("rubric.categories: at least two categories");
  const ids = new Set<string>();
  for (const category of categories) {
    if (ids.has(category.id))
      throw new RubricError(`rubric.categories: duplicate id ${category.id}`);
    ids.add(category.id);
  }
  if (!Array.isArray(value.gates)) throw new RubricError("rubric.gates: must be a list");
  const gates: GateId[] = [];
  for (const gate of value.gates) {
    if (!(GATE_IDS as readonly string[]).includes(gate as string)) {
      throw new RubricError(`rubric.gates: unknown gate ${String(gate)}`);
    }
    if (gates.includes(gate as GateId)) {
      throw new RubricError(`rubric.gates: duplicate gate ${String(gate)}`);
    }
    gates.push(gate as GateId);
  }
  const threshold = number(value.threshold, "rubric.threshold", 0, 100);
  const tieMargin = number(value.tie_margin, "rubric.tie_margin", 0, 20);
  if (!Array.isArray(value.required_sections)) {
    throw new RubricError("rubric.required_sections: must be a list");
  }
  const requiredSections = value.required_sections.map((section, index) =>
    text(section, `rubric.required_sections[${index}]`, 1).toLowerCase(),
  );
  if (new Set(requiredSections).size !== requiredSections.length) {
    throw new RubricError("rubric.required_sections: duplicate section");
  }
  let maxBytes: number | null = null;
  if (value.max_bytes !== null) {
    maxBytes = integer(value.max_bytes, "rubric.max_bytes", 1, Number.MAX_SAFE_INTEGER);
  }
  return {
    schema: RUBRIC_SCHEMA,
    stage: value.stage as Stage,
    categories,
    gates,
    threshold,
    tieMargin,
    requiredSections,
    maxBytes,
  };
}

/** Canonical digest of a rubric: sorted keys, so the same rubric always has the same identity. */
export function rubricSha256(rubric: Rubric): string {
  const canonical = JSON.stringify({
    schema: rubric.schema,
    stage: rubric.stage,
    categories: [...rubric.categories]
      .sort((left, right) => left.id.localeCompare(right.id))
      .map((category) => ({
        id: category.id,
        weight: category.weight,
        floor: category.floor,
        question: category.question,
      })),
    gates: [...rubric.gates].sort(),
    threshold: rubric.threshold,
    tie_margin: rubric.tieMargin,
    required_sections: [...rubric.requiredSections].sort(),
    max_bytes: rubric.maxBytes,
  });
  return createHash("sha256").update(canonical).digest("hex");
}

export function categoryById(rubric: Rubric, id: string): RubricCategory {
  const category = rubric.categories.find((entry) => entry.id === id);
  if (category === undefined) throw new RubricError(`rubric: no category ${id}`);
  return category;
}

export function totalWeight(rubric: Rubric): number {
  return rubric.categories.reduce((sum, category) => sum + category.weight, 0);
}
