/** Shared stage, phase and slot vocabulary used by every contract and by the pure kernel. */

export const STAGES = [
  "spec",
  "spec-review",
  "plan",
  "plan-review",
  "build",
  "build-review",
] as const;
export type Stage = (typeof STAGES)[number];

export const PRODUCER_STAGES = ["spec", "plan", "build"] as const;
export type ProducerStage = (typeof PRODUCER_STAGES)[number];
export const REVIEW_STAGES = ["spec-review", "plan-review", "build-review"] as const;
export type ReviewStage = (typeof REVIEW_STAGES)[number];

export const PHASES = ["Spec", "Plan", "Build"] as const;
export type Phase = (typeof PHASES)[number];

export const SLOTS = ["A", "B", "C"] as const;
export type Slot = (typeof SLOTS)[number];

const STAGE_PHASE: Record<Stage, Phase> = {
  spec: "Spec",
  "spec-review": "Spec",
  plan: "Plan",
  "plan-review": "Plan",
  build: "Build",
  "build-review": "Build",
};

export function phaseOf(stage: Stage): Phase {
  return STAGE_PHASE[stage];
}

export function isReview(stage: Stage): stage is ReviewStage {
  return stage.endsWith("-review");
}

export function isProducer(stage: Stage): stage is ProducerStage {
  return !isReview(stage);
}

export function producerOf(phase: Phase): ProducerStage {
  switch (phase) {
    case "Spec":
      return "spec";
    case "Plan":
      return "plan";
    case "Build":
      return "build";
  }
}

export function reviewerOf(phase: Phase): ReviewStage {
  switch (phase) {
    case "Spec":
      return "spec-review";
    case "Plan":
      return "plan-review";
    case "Build":
      return "build-review";
  }
}

export function nextPhase(phase: Phase): Phase | null {
  const next = PHASES[PHASES.indexOf(phase) + 1];
  return next ?? null;
}
