import { expect, test } from "bun:test";
import { rubricName, rubricScore } from "./rubric-names";

test("a criterion is named in words, and an unknown one keeps its id", () => {
  expect(rubricName("build.correctness")).toBe("Correctness (build)");
  expect(rubricName("spec.fidelity")).toBe("Fidelity (spec)");
  expect(rubricName("build.winner")).toBe("Winner (build)");
  expect(rubricName("custom.thing")).toBe("custom.thing");
  expect(rubricName("build.unknown")).toBe("build.unknown");
});

test("a rubric score carries its scale", () => {
  expect(rubricScore(4)).toBe("4/5");
  expect(rubricScore(3.5)).toBe("3.5/5");
  expect(rubricScore(null)).toBe("\u2014");
});
