import { categoryById, type Rubric, RubricError, rubricSha256, totalWeight } from "./rubrics.ts";

/** A reviewer's answer for one candidate: integer scores with evidence, and the findings behind them. */
export const SCORE_SCHEMA = "patrol.score.v1";
export const SEVERITIES = ["blocking", "major", "minor"] as const;
export type Severity = (typeof SEVERITIES)[number];

export class ScoreError extends Error {
  readonly code = "score";

  constructor(message: string) {
    super(message);
    this.name = "ScoreError";
  }
}

export interface Finding {
  category: string;
  severity: Severity;
  summary: string;
  /** `file:line` inside the reviewed artifact; required for a blocking finding. */
  location: string | null;
}

export interface CategoryScore {
  score: number;
  evidence: string;
}

export interface ScoreResult {
  schema: typeof SCORE_SCHEMA;
  candidate: string;
  rubricSha256: string;
  categories: Record<string, CategoryScore>;
  findings: Finding[];
  /** Categories whose 4 was lowered to 3 because a finding named them. */
  adjusted: string[];
}

const LOCATION = /^[^\s:]+:\d+(?::\d+)?$/;
const SCORE_KEYS = ["schema", "candidate", "rubric_sha256", "categories", "findings"] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(record: Record<string, unknown>, keys: readonly string[], where: string): void {
  for (const key of Object.keys(record)) {
    if (!keys.includes(key)) throw new ScoreError(`${where}: unknown field ${key}`);
  }
  for (const key of keys) {
    if (!(key in record)) throw new ScoreError(`${where}: missing field ${key}`);
  }
}

function nonEmpty(value: unknown, where: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new ScoreError(`${where}: must be a non-empty string`);
  }
  return value.trim();
}

function parseFinding(value: unknown, rubric: Rubric, index: number): Finding {
  const where = `score.findings[${index}]`;
  if (!isRecord(value)) throw new ScoreError(`${where}: must be an object`);
  exactKeys(value, ["category", "severity", "summary", "location"], where);
  const category = nonEmpty(value.category, `${where}.category`);
  if (!rubric.categories.some((entry) => entry.id === category)) {
    throw new ScoreError(`${where}.category: is not a category of the rubric`);
  }
  const severity = value.severity;
  if (!(SEVERITIES as readonly string[]).includes(severity as string)) {
    throw new ScoreError(`${where}.severity: must be blocking, major or minor`);
  }
  const summary = nonEmpty(value.summary, `${where}.summary`);
  let location: string | null = null;
  if (value.location !== null && value.location !== undefined) {
    const raw = nonEmpty(value.location, `${where}.location`);
    if (!LOCATION.test(raw) || raw.startsWith("/") || raw.includes("..")) {
      throw new ScoreError(`${where}.location: must look like a relative path:line`);
    }
    location = raw;
  }
  if (severity === "blocking" && location === null) {
    throw new ScoreError(`${where}: a blocking finding needs a location`);
  }
  return { category, severity: severity as Severity, summary, location };
}

/**
 * Validate one reviewer answer against the rubric it claims to answer.
 *
 * The scores are integers 0–4 with evidence; a finding must name a category of the rubric; a blocking finding
 * must carry `path:line`; a category scored 2 or below must have a finding in that category, and a category
 * scored 4 with a finding is lowered to 3, because 4 means "no finding at all".
 *
 * Rounding: the total is rounded half to **even** at the first decimal using exact integer arithmetic
 * (`num = 1000 * points`, `den = 4 * weights`, half-to-even on `q = floor(num/den)`), so exact `.x5` values such
 * as `56.25` and `18.75` round to `56.2` and `18.8` deterministically.
 *
 * Digest: `rubricDigest` is the digest the caller owns — in the engine it will be the digest recorded with the
 * rubric receipt, not a value recomputed at validation time. The claimed digest must equal it; the rubric is not
 * re-hashed here.
 */
export function parseScoreResult(
  rubric: Rubric,
  rubricDigest: string,
  value: unknown,
  expectedCandidate?: string,
): ScoreResult {
  if (!isRecord(value)) throw new ScoreError("score: must be an object");
  exactKeys(value, SCORE_KEYS, "score");
  if (value.schema !== SCORE_SCHEMA) throw new ScoreError(`score.schema: must be ${SCORE_SCHEMA}`);
  const candidate = nonEmpty(value.candidate, "score.candidate");
  if (expectedCandidate !== undefined && candidate !== expectedCandidate) {
    throw new ScoreError("score.candidate: the score belongs to another candidate");
  }
  const claimed = nonEmpty(value.rubric_sha256, "score.rubric_sha256");
  if (claimed !== rubricDigest) {
    throw new ScoreError("score.rubric_sha256: does not match the rubric in this run");
  }
  if (!isRecord(value.categories)) throw new ScoreError("score.categories: must be an object");
  if (!Array.isArray(value.findings)) throw new ScoreError("score.findings: must be a list");
  const findings = value.findings.map((finding, index) => parseFinding(finding, rubric, index));

  const categories: Record<string, CategoryScore> = {};
  for (const category of rubric.categories) {
    const raw = value.categories[category.id];
    if (raw === undefined) throw new ScoreError(`score.categories.${category.id}: is missing`);
    if (!isRecord(raw)) throw new ScoreError(`score.categories.${category.id}: must be an object`);
    exactKeys(raw, ["score", "evidence"], `score.categories.${category.id}`);
    const score = raw.score;
    if (!Number.isInteger(score) || (score as number) < 0 || (score as number) > 4) {
      throw new ScoreError(`score.categories.${category.id}.score: must be an integer 0-4`);
    }
    const evidence = nonEmpty(raw.evidence, `score.categories.${category.id}.evidence`);
    categories[category.id] = { score: score as number, evidence };
  }
  for (const key of Object.keys(value.categories)) {
    if (!rubric.categories.some((category) => category.id === key)) {
      throw new ScoreError(`score.categories.${key}: is not a category of the rubric`);
    }
  }

  const adjusted: string[] = [];
  for (const category of rubric.categories) {
    const entry = categories[category.id];
    if (entry === undefined) continue;
    const own = findings.filter((finding) => finding.category === category.id);
    if (entry.score <= 2 && own.length === 0) {
      throw new ScoreError(
        `score.categories.${category.id}: a score of ${entry.score} needs a finding in that category`,
      );
    }
    if (entry.score === 4 && own.length > 0) {
      entry.score = 3;
      adjusted.push(category.id);
    }
  }
  return {
    schema: SCORE_SCHEMA,
    candidate,
    rubricSha256: claimed,
    categories,
    findings,
    adjusted: adjusted.sort(),
  };
}

/** `round_half_even(100 · Σ(weight · score) / (4 · Σweight), 1)` using exact integer arithmetic. */
export function total(rubric: Rubric, score: ScoreResult): number {
  const weights = totalWeight(rubric);
  const points = rubric.categories.reduce(
    (sum, category) => sum + category.weight * (score.categories[category.id]?.score ?? 0),
    0,
  );
  const numerator = 1000 * points;
  const denominator = 4 * weights;
  let rounded = Math.floor(numerator / denominator);
  const remainder = numerator % denominator;
  if (2 * remainder > denominator || (2 * remainder === denominator && rounded % 2 === 1)) {
    rounded += 1;
  }
  return rounded / 10;
}

export function categoryScore(score: ScoreResult, rubric: Rubric, id: string): number {
  categoryById(rubric, id);
  return score.categories[id]?.score ?? 0;
}

export function blockingFindings(score: ScoreResult): Finding[] {
  return score.findings.filter((finding) => finding.severity === "blocking");
}

export function majorFindings(score: ScoreResult): Finding[] {
  return score.findings.filter((finding) => finding.severity === "major");
}

export function belowFloor(rubric: Rubric, score: ScoreResult): string[] {
  return rubric.categories
    .filter((category) => categoryScore(score, rubric, category.id) < category.floor)
    .map((category) => category.id);
}

export function rubricMismatch(rubric: Rubric, claimed: string): boolean {
  return claimed !== rubricSha256(rubric);
}

export function scoreForCategory(score: ScoreResult, id: string): CategoryScore | null {
  return score.categories[id] ?? null;
}

export function isSeverity(value: unknown): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value as string);
}

export function rubricErrorOf(error: unknown): RubricError | null {
  return error instanceof RubricError ? error : null;
}
