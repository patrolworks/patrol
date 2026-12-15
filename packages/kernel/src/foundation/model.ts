/** Pure workflow model: stages, candidates, reviewers and the rules attached to them. */

import {
  isReview,
  type Phase,
  phaseOf,
  producerOf,
  reviewerOf,
  type Slot,
  type Stage,
} from "../../../contracts/src/index.ts";
import type { ContextKind } from "../../../contracts/src/ports.ts";

export type Effort = "low" | "medium" | "high" | "xhigh" | "max";

export type AgentSpec = {
  agent: string;
  harness: string;
  model: string;
  effort: Effort | null;
  contexts: ContextKind[];
};

export type CandidateSpec = AgentSpec & {
  slot: Slot;
};

export type StageSpec = {
  phase: Phase;
  candidates: CandidateSpec[];
  reviewer: AgentSpec;
  reviewerFallback: AgentSpec | null;
  rubric: string;
};

export type WorkflowSpec = {
  name: string;
  default: boolean;
  description: string;
  handoff: "automatic" | "manual";
  maxReviewAttempts: number;
  maxInfraRetries: number;
  enabledThrough: Phase;
  stages: Record<Phase, StageSpec>;
};

export type WorkflowRules = {
  handoff: "automatic" | "manual";
  maxReviewAttempts: number;
};

export function rulesOf(workflow: WorkflowSpec): WorkflowRules {
  return { handoff: workflow.handoff, maxReviewAttempts: workflow.maxReviewAttempts };
}

/** The stage configuration a stage or phase belongs to. */
export function stageOf(workflow: WorkflowSpec, stage: Stage): StageSpec;
export function stageOf(workflow: WorkflowSpec, stage: Phase): StageSpec;
export function stageOf(workflow: WorkflowSpec, stage: Stage | Phase): StageSpec {
  const phase: Phase =
    stage === "Spec" || stage === "Plan" || stage === "Build" ? stage : phaseOf(stage);
  return workflow.stages[phase];
}

export function candidateFor(
  workflow: WorkflowSpec,
  stage: Stage,
  slot: Slot,
): CandidateSpec | null {
  if (isReview(stage)) return null;
  const { candidates } = stageOf(workflow, stage);
  return candidates.find((candidate) => candidate.slot === slot) ?? null;
}

/** The blind reviewer of a review stage; falls back only when the primary harness is avoided. */
export function reviewerFor(
  workflow: WorkflowSpec,
  stage: Stage,
  avoidHarnesses: ReadonlySet<string> = new Set(),
): AgentSpec | null {
  if (!isReview(stage)) return null;
  const { reviewer, reviewerFallback } = stageOf(workflow, stage);
  if (!avoidHarnesses.has(reviewer.harness)) return reviewer;
  if (reviewerFallback && !avoidHarnesses.has(reviewerFallback.harness)) return reviewerFallback;
  return null;
}

export function producerStageFor(phase: Phase): Stage {
  return producerOf(phase);
}

export function reviewStageFor(phase: Phase): Stage {
  return reviewerOf(phase);
}
