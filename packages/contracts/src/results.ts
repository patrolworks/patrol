/** Result contracts: one producer result per build/plan/spec candidate and one blind score per reviewer. */

import type { ProducerStage, ReviewStage, Stage } from "./stages.ts";
import type { InputRef } from "./task.ts";

export const MAX_RESULT_BYTES = 256 * 1024;

export type OutputRef = {
  kind: string;
  filename: string;
};

export type ResultBase = {
  schema_version: 1;
  execution_id: string;
  stage: Stage;
  summary: string;
  observed_head_sha: string;
  inputs: InputRef[];
  outputs?: OutputRef[];
  prerequisite?: string | null;
  skills_used?: string[];
};

export type ProducerResult = ResultBase & {
  stage: ProducerStage;
  status: "succeeded" | "blocked";
  scope?: string[];
};

export type CategoryScore = {
  score: number;
  evidence: string;
};

export type ScoreFinding = {
  severity: "blocking" | "major" | "minor";
  category: string;
  summary: string;
  location?: string | null;
};

/** Common canonical fields shared by both ScoreResult shapes. */
export type ScoreResultBase = {
  schema_version: 1;
  execution_id: string;
  stage: ReviewStage;
  summary: string;
  observed_head_sha: string;
  inputs: InputRef[];
  outputs?: OutputRef[];
  skills_used?: string[];
  candidate: string;
  rubric_sha256: string;
};

/** A scored candidate: prerequisite is present and null; categories/findings are present. */
export type ScoredScoreResult = ScoreResultBase & {
  status: "scored";
  prerequisite: null;
  categories: Record<string, CategoryScore>;
  findings: ScoreFinding[];
};

/** A blocked review: prerequisite is non-empty; categories and findings keys are absent. */
export type BlockedScoreResult = ScoreResultBase & {
  status: "blocked";
  prerequisite: string;
};

export type ScoreResult = ScoredScoreResult | BlockedScoreResult;

export type ScoreStatus = ScoreResult["status"];

export type StageResult = ProducerResult | ScoreResult;

/** The outputs a successful producer stage must deliver, by kind and filename. */
export const EXPECTED_OUTPUTS: Record<ProducerStage, Record<string, string>> = {
  spec: { spec: "spec.md" },
  plan: { plan: "plan.md" },
  build: { patch: "changes.patch.txt", "build-report": "build-report.md" },
};
