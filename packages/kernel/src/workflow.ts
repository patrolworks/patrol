/** Pure stage transitions. The same inputs always give the same decision. */

import {
  isReview,
  nextPhase,
  type Phase,
  phaseOf,
  producerOf,
  reviewerOf,
  type Stage,
} from "../../contracts/src/index.ts";

export type {
  AgentSpec,
  CandidateSpec,
  Effort,
  StageSpec,
  WorkflowRules,
  WorkflowSpec,
} from "./foundation/model.ts";
export {
  candidateFor,
  producerStageFor,
  reviewerFor,
  reviewStageFor,
  rulesOf,
  stageOf,
} from "./foundation/model.ts";

export type Cursor = { stage: Stage; attempt: number };
export type Rules = { handoff: "automatic" | "manual"; maxReviewAttempts: number };
export type CiState = "success" | "failure" | "pending" | "infra";

export type Outcome =
  | { kind: "ProducerSucceeded" }
  | { kind: "ReviewApproved" }
  | { kind: "ChangesRequested" }
  | { kind: "StepBlocked"; reason: string }
  | { kind: "BuildVerdict"; ci: CiState; reason?: string }
  | { kind: "Merged"; compliant: boolean }
  | { kind: "ClosedUnmerged" };

export type Decision =
  | { kind: "Dispatch"; stage: Stage; attempt: number }
  | { kind: "AwaitApproval"; phase: Phase }
  | { kind: "AwaitCi" }
  | { kind: "MarkReady" }
  | { kind: "Block"; reason: string }
  | { kind: "Done" }
  | { kind: "RecordViolation"; reason: string };

export function nextPhaseOf(phase: Phase): Phase | null {
  return nextPhase(phase);
}

/** After a manual handoff approval, the following phase starts at its first attempt. */
export function approveHandoff(phase: Phase): Decision {
  const following = nextPhase(phase);
  if (following === null) return { kind: "Block", reason: `no phase after ${phase}` };
  return { kind: "Dispatch", stage: producerOf(following), attempt: 1 };
}

export function decide(cursor: Cursor, outcome: Outcome, rules: Rules): Decision {
  const phase = phaseOf(cursor.stage);
  const reviewing = isReview(cursor.stage);
  const mismatch = (): Decision => ({
    kind: "Block",
    reason: `outcome ${outcome.kind} is not valid for ${cursor.stage}`,
  });
  switch (outcome.kind) {
    case "StepBlocked":
      return { kind: "Block", reason: outcome.reason };
    case "ProducerSucceeded":
      return reviewing
        ? mismatch()
        : { kind: "Dispatch", stage: reviewerOf(phase), attempt: cursor.attempt };
    case "ReviewApproved": {
      if (!reviewing) return mismatch();
      if (phase === "Build") return { kind: "AwaitCi" };
      const following = nextPhase(phase);
      if (following === null) return { kind: "Block", reason: `no phase after ${phase}` };
      return rules.handoff === "manual"
        ? { kind: "AwaitApproval", phase }
        : { kind: "Dispatch", stage: producerOf(following), attempt: 1 };
    }
    case "ChangesRequested":
      return reviewing ? rework(cursor, rules, "no candidate reached the bar") : mismatch();
    case "BuildVerdict": {
      if (cursor.stage !== "build-review") return mismatch();
      if (outcome.ci === "success") return { kind: "MarkReady" };
      if (outcome.ci === "pending") return { kind: "AwaitCi" };
      if (outcome.ci === "infra")
        return { kind: "Block", reason: outcome.reason || "CI infrastructure failure" };
      return rework(cursor, rules, "CI failed");
    }
    case "Merged":
      return outcome.compliant
        ? { kind: "Done" }
        : { kind: "RecordViolation", reason: "pull request merged outside the approved candidate" };
    case "ClosedUnmerged":
      return { kind: "Block", reason: "pull request closed without merge" };
  }
}

function rework(cursor: Cursor, rules: Rules, why: string): Decision {
  if (cursor.attempt >= rules.maxReviewAttempts) {
    return { kind: "Block", reason: `review limit reached (${rules.maxReviewAttempts}): ${why}` };
  }
  return {
    kind: "Dispatch",
    stage: producerOf(phaseOf(cursor.stage)),
    attempt: cursor.attempt + 1,
  };
}
