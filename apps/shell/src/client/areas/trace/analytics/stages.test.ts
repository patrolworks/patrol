import { expect, test } from "bun:test";
import { orderedStages } from "./stages";

test("the stages of a run come in workflow order, not in the order the name sorts", () => {
  expect(orderedStages(["build", "build-review", "plan", "plan-review", "spec", "spec-review"])).toEqual([
    "spec",
    "spec-review",
    "plan",
    "plan-review",
    "build",
    "build-review",
  ]);
  // A stage the flow does not know keeps its place after the known ones.
  expect(orderedStages(["deploy", "spec"])).toEqual(["spec", "deploy"]);
});
