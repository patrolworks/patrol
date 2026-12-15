/** Result contracts: one producer result per build/plan/spec candidate and one blind score per reviewer. */

import type { ProducerStage, ReviewStage, Slot, Stage } from "./stages.ts";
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

export type ScoreResult = ResultBase & {
  stage: ReviewStage;
  status: "scored" | "blocked";
  candidate: Slot;
  rubric_sha256: string;
  categories?: Record<string, CategoryScore>;
  findings?: ScoreFinding[];
};

export type StageResult = ProducerResult | ScoreResult;

/** The outputs a successful producer stage must deliver, by kind and filename. */
export const EXPECTED_OUTPUTS: Record<ProducerStage, Record<string, string>> = {
  spec: { spec: "spec.md" },
  plan: { plan: "plan.md" },
  build: { patch: "changes.patch.txt", "build-report": "build-report.md" },
};
