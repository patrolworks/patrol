import {
  type InputRef,
  type OutputRef,
  phaseOf,
  REVIEW_STAGES,
  type ReviewStage,
  type ScoreResult as ScoreResultDocument,
} from "../../contracts/src/index.ts";
import { categoryById, type Rubric, RubricError, rubricSha256, totalWeight } from "./rubrics.ts";

/** A reviewer's answer for one candidate: canonical wire shape, validated with rubric context. */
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

export interface ScoreResultBase {
  schemaVersion: 1;
  executionId: string;
  stage: ReviewStage;
  summary: string;
  observedHeadSha: string;
  inputs: InputRef[];
  outputs?: OutputRef[];
  skillsUsed?: string[];
  candidate: string;
  rubricSha256: string;
}

export interface ScoredScoreResult extends ScoreResultBase {
  status: "scored";
  prerequisite: null;
  categories: Record<string, CategoryScore>;
  findings: Finding[];
  /** Categories whose 4 was lowered to 3 because a finding named them; internal, never on the wire. */
  adjusted: string[];
}

export interface BlockedScoreResult extends ScoreResultBase {
  status: "blocked";
  prerequisite: string;
}

export type ScoreResult = ScoredScoreResult | BlockedScoreResult;

/** Mandatory caller/envelope identity the score claims must match. */
export interface ScoreExpectation {
  expectedCandidate: string;
  expectedExecutionId: string;
  expectedStage: ReviewStage;
  expectedInputs: readonly InputRef[];
  expectedHeadSha: string;
}

const CANDIDATE = /^[A-Za-z0-9_-]{1,64}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const GIT_SHA = /^[0-9a-f]{40}$/;
const FILENAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const LOCATION = /^[^\s:]+:\d+(?::\d+)?$/;

const COMMON_KEYS = [
  "schema_version",
  "execution_id",
  "stage",
  "summary",
  "observed_head_sha",
  "inputs",
  "outputs",
  "prerequisite",
  "skills_used",
  "status",
  "candidate",
  "rubric_sha256",
] as const;
const COMMON_REQUIRED = [
  "schema_version",
  "execution_id",
  "stage",
  "summary",
  "observed_head_sha",
  "inputs",
  "prerequisite",
  "status",
  "candidate",
  "rubric_sha256",
] as const;
const SCORED_KEYS = [...COMMON_KEYS, "categories", "findings"] as const;
const SCORED_REQUIRED = [...COMMON_REQUIRED, "categories", "findings"] as const;
const BLOCKED_KEYS = [...COMMON_KEYS] as const;
const BLOCKED_REQUIRED = [...COMMON_REQUIRED] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  required: readonly string[],
  where: string,
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) throw new ScoreError(`${where}: unknown field ${key}`);
  }
  for (const key of required) {
    if (!Object.hasOwn(record, key)) throw new ScoreError(`${where}: missing field ${key}`);
  }
}

function rawString(value: unknown, where: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new ScoreError(`${where}: must be a non-empty string`);
  }
  return value;
}

function patternString(value: unknown, pattern: RegExp, where: string, label: string): string {
  if (typeof value !== "string" || !pattern.test(value)) {
    throw new ScoreError(`${where}: must be ${label}`);
  }
  return value;
}

function reviewStageOf(value: unknown, where: string): ReviewStage {
  if (typeof value !== "string" || !(REVIEW_STAGES as readonly string[]).includes(value)) {
    throw new ScoreError(`${where}: must be a review stage`);
  }
  return value as ReviewStage;
}

function parseInputs(value: unknown, where: string): InputRef[] {
  if (!Array.isArray(value)) throw new ScoreError(`${where}: must be a list`);
  return value.map((item, index) => {
    const itemPath = `${where}[${index}]`;
    if (!isRecord(item)) throw new ScoreError(`${itemPath}: must be an object`);
    checkKeys(item, ["kind", "id", "sha256"], ["kind", "id", "sha256"], itemPath);
    return {
      kind: rawString(item.kind, `${itemPath}.kind`),
      id: rawString(item.id, `${itemPath}.id`),
      sha256: patternString(item.sha256, SHA256, `${itemPath}.sha256`, "a 64-hex sha"),
    };
  });
}

function parseOutputs(value: unknown, where: string): OutputRef[] {
  if (!Array.isArray(value)) throw new ScoreError(`${where}: must be a list`);
  return value.map((item, index) => {
    const itemPath = `${where}[${index}]`;
    if (!isRecord(item)) throw new ScoreError(`${itemPath}: must be an object`);
    checkKeys(item, ["kind", "filename"], ["kind", "filename"], itemPath);
    return {
      kind: rawString(item.kind, `${itemPath}.kind`),
      filename: patternString(item.filename, FILENAME, `${itemPath}.filename`, "a filename"),
    };
  });
}

function parseSkills(value: unknown, where: string): string[] {
  if (!Array.isArray(value)) throw new ScoreError(`${where}: must be a list`);
  return value.map((item, index) => {
    if (typeof item !== "string") throw new ScoreError(`${where}[${index}]: must be a string`);
    return item;
  });
}

function sameInputs(left: readonly InputRef[], right: readonly InputRef[]): boolean {
  const key = (input: InputRef) => JSON.stringify([input.kind, input.id, input.sha256]);
  const a = left.map(key).sort();
  const b = right.map(key).sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function parseFinding(value: unknown, rubric: Rubric, index: number): Finding {
  const where = `score.findings[${index}]`;
  if (!isRecord(value)) throw new ScoreError(`${where}: must be an object`);
  checkKeys(
    value,
    ["category", "severity", "summary", "location"],
    ["category", "severity", "summary"],
    where,
  );
  const category = rawString(value.category, `${where}.category`);
  if (!rubric.categories.some((entry) => entry.id === category)) {
    throw new ScoreError(`${where}.category: is not a category of the rubric`);
  }
  const severity = value.severity;
  if (!(SEVERITIES as readonly string[]).includes(severity as string)) {
    throw new ScoreError(`${where}.severity: must be blocking, major or minor`);
  }
  const summary = rawString(value.summary, `${where}.summary`);
  let location: string | null = null;
  if (Object.hasOwn(value, "location") && value.location !== null && value.location !== undefined) {
    if (typeof value.location !== "string" || value.location.length === 0) {
      throw new ScoreError(`${where}.location: must be a non-empty string`);
    }
    if (
      !LOCATION.test(value.location) ||
      value.location.startsWith("/") ||
      value.location.includes("..")
    ) {
      throw new ScoreError(`${where}.location: must look like a relative path:line`);
    }
    location = value.location;
  }
  if (severity === "blocking" && location === null) {
    throw new ScoreError(`${where}: a blocking finding needs a location`);
  }
  return { category, severity: severity as Severity, summary, location };
}

function parseCategories(value: unknown, rubric: Rubric): Record<string, CategoryScore> {
  if (!isRecord(value)) throw new ScoreError("score.categories: must be an object");
  const categories: Record<string, CategoryScore> = {};
  for (const category of rubric.categories) {
    const raw = value[category.id];
    if (raw === undefined) {
      throw new ScoreError(`score.categories.${category.id}: is missing`);
    }
    if (!isRecord(raw)) {
      throw new ScoreError(`score.categories.${category.id}: must be an object`);
    }
    checkKeys(raw, ["score", "evidence"], ["score", "evidence"], `score.categories.${category.id}`);
    const score = raw.score;
    if (!Number.isInteger(score) || (score as number) < 0 || (score as number) > 4) {
      throw new ScoreError(`score.categories.${category.id}.score: must be an integer 0-4`);
    }
    const evidence = rawString(raw.evidence, `score.categories.${category.id}.evidence`);
    categories[category.id] = { score: score as number, evidence };
  }
  for (const key of Object.keys(value)) {
    if (!rubric.categories.some((category) => category.id === key)) {
      throw new ScoreError(`score.categories.${key}: is not a category of the rubric`);
    }
  }
  return categories;
}

function parseExpectation(value: unknown, rubricDigest: unknown): ScoreExpectation {
  if (!isRecord(value)) throw new ScoreError("score.expected: expectation is required");
  const expectedCandidate = rawString(value.expectedCandidate, "score.expected.expectedCandidate");
  const expectedExecutionId = rawString(
    value.expectedExecutionId,
    "score.expected.expectedExecutionId",
  );
  const expectedStage = reviewStageOf(value.expectedStage, "score.expected.expectedStage");
  if (!Array.isArray(value.expectedInputs)) {
    throw new ScoreError("score.expected.expectedInputs: must be a list");
  }
  const expectedInputs = parseInputs(value.expectedInputs, "score.expected.expectedInputs");
  const expectedHeadSha = patternString(
    value.expectedHeadSha,
    GIT_SHA,
    "score.expected.expectedHeadSha",
    "a 40-hex expected head sha",
  );
  patternString(rubricDigest, SHA256, "score.expected.rubricDigest", "a 64-hex digest");
  return {
    expectedCandidate,
    expectedExecutionId,
    expectedStage,
    expectedInputs,
    expectedHeadSha,
  };
}

/**
 * Validate one reviewer answer against the rubric and caller context, returning the internal normalized value.
 *
 * Shape is checked strictly per status: scored vs blocked. Identity claims (execution, stage, inputs, observed head,
 * candidate, rubric digest) must match the caller's `expected`; the rubric digest is the caller-owned receipt value
 * and is never recomputed here. A scored result may lower a 4 to 3 when a finding names its category; `adjusted`
 * is returned internally and is not part of the wire document. A blocked result has no categories/findings and no
 * total.
 */
export function parseScoreResult(
  rubric: Rubric,
  rubricDigest: string,
  value: unknown,
  expected: ScoreExpectation,
): ScoreResult {
  if (!isRecord(value)) throw new ScoreError("score: must be an object");
  const status = value.status;
  if (status !== "scored" && status !== "blocked") {
    throw new ScoreError("score.status: must be scored or blocked");
  }
  checkKeys(
    value,
    status === "scored" ? SCORED_KEYS : BLOCKED_KEYS,
    status === "scored" ? SCORED_REQUIRED : BLOCKED_REQUIRED,
    "score",
  );
  const expectation = parseExpectation(expected, rubricDigest);
  if (value.schema_version !== 1) {
    throw new ScoreError("score.schema_version: must be 1");
  }
  const executionId = rawString(value.execution_id, "score.execution_id");
  if (executionId !== expectation.expectedExecutionId) {
    throw new ScoreError("score.execution_id: does not match the expected execution");
  }
  const stage = reviewStageOf(value.stage, "score.stage");
  if (stage !== expectation.expectedStage) {
    throw new ScoreError("score.stage: does not match the expected stage");
  }
  if (rubric.stage !== phaseOf(stage)) {
    throw new ScoreError("score.stage: does not match the rubric stage");
  }
  const summary = rawString(value.summary, "score.summary");
  const observedHeadSha = patternString(
    value.observed_head_sha,
    GIT_SHA,
    "score.observed_head_sha",
    "a 40-hex sha",
  );
  if (observedHeadSha !== expectation.expectedHeadSha) {
    throw new ScoreError("score.observed_head_sha: does not match expected_head_sha");
  }
  const inputs = parseInputs(value.inputs, "score.inputs");
  if (!sameInputs(inputs, expectation.expectedInputs)) {
    throw new ScoreError("score.inputs: do not match the expected inputs");
  }
  const outputs = Object.hasOwn(value, "outputs")
    ? parseOutputs(value.outputs, "score.outputs")
    : undefined;
  const skillsUsed = Object.hasOwn(value, "skills_used")
    ? parseSkills(value.skills_used, "score.skills_used")
    : undefined;
  const candidate = rawString(value.candidate, "score.candidate");
  if (!CANDIDATE.test(candidate)) {
    throw new ScoreError("score.candidate: must match ^[A-Za-z0-9_-]{1,64}$");
  }
  if (candidate !== expectation.expectedCandidate) {
    throw new ScoreError("score.candidate: belongs to another candidate");
  }
  const claimed = patternString(value.rubric_sha256, SHA256, "score.rubric_sha256", "a 64-hex sha");
  if (claimed !== rubricDigest) {
    throw new ScoreError("score.rubric_sha256: does not match the rubric in this run");
  }

  const base: ScoreResultBase = {
    schemaVersion: 1,
    executionId,
    stage,
    summary,
    observedHeadSha,
    inputs,
    ...(outputs === undefined ? {} : { outputs }),
    ...(skillsUsed === undefined ? {} : { skillsUsed }),
    candidate,
    rubricSha256: claimed,
  };

  if (status === "blocked") {
    const prerequisite = value.prerequisite;
    if (typeof prerequisite !== "string" || prerequisite.trim().length === 0) {
      throw new ScoreError("score.prerequisite: blocked result needs a non-empty prerequisite");
    }
    return { ...base, status: "blocked", prerequisite };
  }

  if (value.prerequisite !== null) {
    throw new ScoreError("score.prerequisite: scored result must set prerequisite to null");
  }
  const categories = parseCategories(value.categories, rubric);
  if (!Array.isArray(value.findings)) throw new ScoreError("score.findings: must be a list");
  const findings = value.findings.map((finding, index) => parseFinding(finding, rubric, index));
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
    ...base,
    status: "scored",
    prerequisite: null,
    categories,
    findings,
    adjusted: adjusted.sort(),
  };
}

/** Canonical wire document of a parsed score (normalized, without the internal `adjusted` field). */
export function scoreWire(score: ScoreResult): ScoreResultDocument {
  const common = {
    schema_version: 1 as const,
    execution_id: score.executionId,
    stage: score.stage,
    summary: score.summary,
    observed_head_sha: score.observedHeadSha,
    inputs: score.inputs.map((input) => ({ ...input })),
    ...(score.outputs === undefined
      ? {}
      : { outputs: score.outputs.map((output) => ({ ...output })) }),
    ...(score.skillsUsed === undefined ? {} : { skills_used: [...score.skillsUsed] }),
    candidate: score.candidate,
    rubric_sha256: score.rubricSha256,
  };
  if (score.status === "blocked") {
    return { ...common, prerequisite: score.prerequisite, status: "blocked" };
  }
  return {
    ...common,
    prerequisite: null,
    status: "scored",
    categories: Object.fromEntries(
      Object.entries(score.categories).map(([id, category]) => [
        id,
        { score: category.score, evidence: category.evidence },
      ]),
    ),
    findings: score.findings.map((finding) => ({
      category: finding.category,
      severity: finding.severity,
      summary: finding.summary,
      location: finding.location,
    })),
  };
}

/** `round_half_even(100 · Σ(weight · score) / (4 · Σweight), 1)` using exact integer arithmetic. */
export function total(rubric: Rubric, score: ScoreResult): number {
  if (score.status === "blocked") {
    throw new ScoreError("score: a blocked result has no total");
  }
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
  if (score.status === "blocked") return 0;
  return score.categories[id]?.score ?? 0;
}

export function blockingFindings(score: ScoreResult): Finding[] {
  if (score.status === "blocked") return [];
  return score.findings.filter((finding) => finding.severity === "blocking");
}

export function majorFindings(score: ScoreResult): Finding[] {
  if (score.status === "blocked") return [];
  return score.findings.filter((finding) => finding.severity === "major");
}

export function belowFloor(rubric: Rubric, score: ScoreResult): string[] {
  if (score.status === "blocked") return [];
  return rubric.categories
    .filter((category) => categoryScore(score, rubric, category.id) < category.floor)
    .map((category) => category.id);
}

export function rubricMismatch(rubric: Rubric, claimed: string): boolean {
  return claimed !== rubricSha256(rubric);
}

export function scoreForCategory(score: ScoreResult, id: string): CategoryScore | null {
  if (score.status === "blocked") return null;
  return score.categories[id] ?? null;
}

export function isSeverity(value: unknown): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value as string);
}

export function rubricErrorOf(error: unknown): RubricError | null {
  return error instanceof RubricError ? error : null;
}
