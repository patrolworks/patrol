import { expect, test } from "bun:test";
import type { Phase, Stage } from "../../packages/contracts/src/index.ts";
import {
  approveHandoff,
  candidateFor,
  type Decision,
  decide,
  nextPhaseOf,
  type Outcome,
  type Rules,
  reviewerFor,
  rulesOf,
  stageOf,
  type WorkflowSpec,
} from "../../packages/kernel/src/workflow.ts";

const AUTO: Rules = { handoff: "automatic", maxReviewAttempts: 3 };
const MANUAL: Rules = { handoff: "manual", maxReviewAttempts: 3 };

function workflow(): WorkflowSpec {
  const agent = (name: string, harness: string) => ({
    agent: name,
    harness,
    model: "model",
    effort: null,
    contexts: [],
  });
  return {
    name: "default",
    default: true,
    description: "",
    handoff: "manual",
    maxReviewAttempts: 3,
    maxInfraRetries: 2,
    enabledThrough: "Build",
    stages: {
      Spec: {
        phase: "Spec",
        candidates: [
          { ...agent("p:analyst", "claude"), slot: "A" },
          { ...agent("p:analyst", "pi"), slot: "B" },
        ],
        reviewer: agent("p:spec-reviewer", "codex"),
        reviewerFallback: agent("p:spec-reviewer", "opencode"),
        rubric: "rubrics/spec.yaml",
      },
      Plan: {
        phase: "Plan",
        candidates: [{ ...agent("p:architect", "claude"), slot: "A" }],
        reviewer: agent("p:architecture-reviewer", "codex"),
        reviewerFallback: null,
        rubric: "rubrics/plan.yaml",
      },
      Build: {
        phase: "Build",
        candidates: [{ ...agent("p:developer", "claude"), slot: "A" }],
        reviewer: agent("p:code-reviewer", "codex"),
        reviewerFallback: agent("p:code-reviewer", "pi"),
        rubric: "rubrics/build.yaml",
      },
    },
  };
}

const transitions: Array<[Stage, number, Outcome, Rules, Decision]> = [
  [
    "spec",
    1,
    { kind: "ProducerSucceeded" },
    AUTO,
    { kind: "Dispatch", stage: "spec-review", attempt: 1 },
  ],
  [
    "spec",
    2,
    { kind: "ProducerSucceeded" },
    AUTO,
    { kind: "Dispatch", stage: "spec-review", attempt: 2 },
  ],
  [
    "spec-review",
    1,
    { kind: "ReviewApproved" },
    AUTO,
    { kind: "Dispatch", stage: "plan", attempt: 1 },
  ],
  ["spec-review", 1, { kind: "ReviewApproved" }, MANUAL, { kind: "AwaitApproval", phase: "Spec" }],
  [
    "plan-review",
    2,
    { kind: "ReviewApproved" },
    AUTO,
    { kind: "Dispatch", stage: "build", attempt: 1 },
  ],
  ["build-review", 1, { kind: "ReviewApproved" }, AUTO, { kind: "AwaitCi" }],
  ["build-review", 1, { kind: "ReviewApproved" }, MANUAL, { kind: "AwaitCi" }],
  [
    "spec-review",
    1,
    { kind: "ChangesRequested" },
    AUTO,
    { kind: "Dispatch", stage: "spec", attempt: 2 },
  ],
  [
    "spec-review",
    2,
    { kind: "ChangesRequested" },
    AUTO,
    { kind: "Dispatch", stage: "spec", attempt: 3 },
  ],
  [
    "spec-review",
    3,
    { kind: "ChangesRequested" },
    AUTO,
    { kind: "Block", reason: "review limit reached (3): no candidate reached the bar" },
  ],
  [
    "build-review",
    3,
    { kind: "BuildVerdict", ci: "failure" },
    AUTO,
    { kind: "Block", reason: "review limit reached (3): CI failed" },
  ],
  ["build-review", 1, { kind: "BuildVerdict", ci: "success" }, AUTO, { kind: "MarkReady" }],
  ["build-review", 1, { kind: "BuildVerdict", ci: "pending" }, AUTO, { kind: "AwaitCi" }],
  [
    "build-review",
    1,
    { kind: "BuildVerdict", ci: "infra", reason: "CI unavailable" },
    AUTO,
    { kind: "Block", reason: "CI unavailable" },
  ],
  [
    "build-review",
    1,
    { kind: "BuildVerdict", ci: "failure" },
    AUTO,
    { kind: "Dispatch", stage: "build", attempt: 2 },
  ],
  ["build-review", 1, { kind: "Merged", compliant: true }, AUTO, { kind: "Done" }],
  [
    "build-review",
    1,
    { kind: "Merged", compliant: false },
    AUTO,
    { kind: "RecordViolation", reason: "pull request merged outside the approved candidate" },
  ],
  [
    "build-review",
    1,
    { kind: "ClosedUnmerged" },
    AUTO,
    { kind: "Block", reason: "pull request closed without merge" },
  ],
];

for (const [stage, attempt, outcome, rules, want] of transitions) {
  test(`${stage} attempt ${attempt} ${outcome.kind} -> ${want.kind}`, () => {
    expect(decide({ stage, attempt }, outcome, rules)).toEqual(want);
  });
}

test("mismatched outcomes block instead of guessing", () => {
  expect(decide({ stage: "spec-review", attempt: 1 }, { kind: "ProducerSucceeded" }, AUTO)).toEqual(
    {
      kind: "Block",
      reason: "outcome ProducerSucceeded is not valid for spec-review",
    },
  );
  expect(decide({ stage: "spec", attempt: 1 }, { kind: "ChangesRequested" }, AUTO)).toEqual({
    kind: "Block",
    reason: "outcome ChangesRequested is not valid for spec",
  });
  expect(
    decide({ stage: "plan-review", attempt: 1 }, { kind: "BuildVerdict", ci: "success" }, AUTO),
  ).toEqual({
    kind: "Block",
    reason: "outcome BuildVerdict is not valid for plan-review",
  });
});

test("StepBlocked carries its reason", () => {
  expect(
    decide({ stage: "build", attempt: 1 }, { kind: "StepBlocked", reason: "need a plan" }, AUTO),
  ).toEqual({
    kind: "Block",
    reason: "need a plan",
  });
});

test("manual handoff approval starts the next phase once", () => {
  expect(approveHandoff("Spec")).toEqual({ kind: "Dispatch", stage: "plan", attempt: 1 });
  expect(approveHandoff("Plan")).toEqual({ kind: "Dispatch", stage: "build", attempt: 1 });
  expect(approveHandoff("Build")).toEqual({ kind: "Block", reason: "no phase after Build" });
});

test("workflow model exposes phases, candidates and blind reviewers", () => {
  const model = workflow();
  expect(rulesOf(model)).toEqual({ handoff: "manual", maxReviewAttempts: 3 });
  expect(nextPhaseOf("Spec")).toBe("Plan");
  expect(nextPhaseOf("Build")).toBeNull();
  expect(stageOf(model, "spec-review").phase).toBe("Spec");
  expect(stageOf(model, "Plan" as Phase).rubric).toBe("rubrics/plan.yaml");
  expect(candidateFor(model, "build", "A")?.agent).toBe("p:developer");
  expect(candidateFor(model, "build", "B")).toBeNull();
  expect(candidateFor(model, "build-review", "A")).toBeNull();
  expect(reviewerFor(model, "spec")).toBeNull();
  expect(reviewerFor(model, "spec-review")?.harness).toBe("codex");
  expect(reviewerFor(model, "spec-review", new Set(["codex"]))?.harness).toBe("opencode");
  expect(reviewerFor(model, "spec-review", new Set(["codex", "opencode"]))).toBeNull();
  expect(reviewerFor(model, "plan-review", new Set(["codex"]))).toBeNull();
  expect(reviewerFor(model, "spec", new Set(["codex"]))).toBeNull();
});
