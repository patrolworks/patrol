import { describe, expect, test } from "bun:test";
import { validateProducerResult } from "../../packages/contracts/src/index.ts";
import {
  fakeIssueDigest,
  fakeIssueNumber,
  fakeRepositorySha,
  produceFakeSpec,
  reviewBlindSpec,
} from "../../packages/harness/src/index.ts";
import type { Rubric } from "../../packages/kernel/src/rubrics.ts";

const rubric: Rubric = {
  schema: "patrol.rubric.v1",
  stage: "Spec",
  categories: [
    { id: "clarity", weight: 3, floor: 2, question: "Is every requirement checkable by a test?" },
    {
      id: "scope",
      weight: 1,
      floor: 1,
      question: "Is the scope the smallest that solves the issue?",
    },
  ],
  gates: [],
  threshold: 70,
  tieMargin: 0,
  requiredSections: [],
  maxBytes: null,
};

describe("fake producer", () => {
  const input = {
    key: "C-1",
    repo: "acme/web",
    title: "Add health endpoint",
    slot: "A",
    executionId: "exec-1",
    skillsUsed: ["patrol-workflow:specification"],
  };

  test("is deterministic and derived from key/repo/title/slot", () => {
    const first = produceFakeSpec(input);
    const second = produceFakeSpec(input);
    expect(first).toEqual(second);
    expect(first.artifact).toContain("# Goal");
    expect(first.artifact).toContain("# Requirements");
    expect(first.artifact).toContain("# Acceptance");
    expect(first.artifact).toContain("R1:");
    expect(first.headSha).toMatch(/^[0-9a-f]{40}$/);
    expect(first.tokens).toBeGreaterThan(0);
    expect(first.latencySeconds).toBeGreaterThan(0);
    expect(validateProducerResult(first.result)).toEqual([]);

    expect(produceFakeSpec({ ...input, key: "C-2" }).artifact).not.toBe(first.artifact);
    expect(produceFakeSpec({ ...input, repo: "acme/api" }).artifact).not.toBe(first.artifact);
    expect(produceFakeSpec({ ...input, title: "Another title" }).artifact).not.toBe(first.artifact);
    expect(produceFakeSpec({ ...input, slot: "B" }).tokens).not.toBe(first.tokens);
    expect(produceFakeSpec({ ...input, executionId: "exec-2" }).result.execution_id).toBe("exec-2");
  });

  test("fake repository and issue metadata are reproducible hex values", () => {
    expect(fakeRepositorySha("acme/web", "C-1")).toBe(fakeRepositorySha("acme/web", "C-1"));
    expect(fakeRepositorySha("acme/web", "C-1")).toMatch(/^[0-9a-f]{40}$/);
    expect(fakeIssueDigest("C-1")).toMatch(/^[0-9a-f]{64}$/);
    expect(fakeIssueNumber("C-1")).toBeGreaterThanOrEqual(1);
  });
});

describe("fake blind reviewer", () => {
  const request = {
    candidateId: "A",
    artifact: { kind: "spec" as const, digest: "a".repeat(64), text: "# Goal\n\nR1: do it.\n" },
    rubric,
    rubricSha256: "b".repeat(64),
  };

  test("returns a valid deterministic score for every rubric category", () => {
    const first = reviewBlindSpec(request);
    expect(reviewBlindSpec(request)).toEqual(first);
    expect(first.schema).toBe("patrol.score.v1");
    expect(first.candidate).toBe("A");
    expect(first.rubric_sha256).toBe("b".repeat(64));
    expect(Object.keys(first.categories).sort()).toEqual(["clarity", "scope"]);
    for (const entry of Object.values(first.categories)) {
      expect(entry.score).toBeGreaterThanOrEqual(3);
      expect(entry.score).toBeLessThanOrEqual(4);
      expect(entry.evidence.length).toBeGreaterThan(0);
    }
    expect(first.findings).toEqual([]);
    const changed = reviewBlindSpec({
      ...request,
      artifact: { ...request.artifact, digest: "c".repeat(64) },
    });
    expect(changed.categories).not.toEqual(first.categories);
  });

  test("the blind request shape has no author harness/model/slot fields", () => {
    expect(Object.keys(request).sort()).toEqual([
      "artifact",
      "candidateId",
      "rubric",
      "rubricSha256",
    ]);
    expect(request).not.toHaveProperty("harness");
    expect(request).not.toHaveProperty("model");
    expect(request).not.toHaveProperty("slot");
    expect(request).not.toHaveProperty("agent");
    expect(request).not.toHaveProperty("effort");
  });

  test("uses the supplied rubric digest rather than recomputing it", () => {
    const digest = "c".repeat(64);
    const result = reviewBlindSpec({ ...request, rubricSha256: digest });
    expect(result.rubric_sha256).toBe(digest);
  });
});
