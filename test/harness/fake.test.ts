import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  type TaskEnvelope,
  validateProducerResult,
  validateScoreResult,
  validateTaskEnvelope,
} from "../../packages/contracts/src/index.ts";
import {
  fakeBlockedScore,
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

const envelope: TaskEnvelope = {
  schema_version: 1,
  execution_id: "exec-review-1",
  card_id: "C-1",
  generation: 1,
  stage: "spec-review",
  attempt: 1,
  candidate: "A",
  issue: { number: 1, snapshot_sha256: "f".repeat(64) },
  repository: { base_sha: "a".repeat(40), expected_head_sha: "a".repeat(40) },
  profile: { name: "patrol-spec-reviewer:spec-reviewer", sha256: "d".repeat(64) },
  inputs: [{ kind: "spec", id: "spec-1", sha256: "e".repeat(64) }],
  feedback: [],
  limits: { deadline_seconds: 60 },
};

describe("fake producer", () => {
  const input = {
    key: "C-1",
    repo: "acme/web",
    title: "Add health endpoint",
    slot: "A",
    executionId: "exec-1",
    skillsUsed: ["patrol-analyst:specification"],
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
    envelope,
  };

  test("emits the canonical scored wire result with reviewer identity", () => {
    expect(validateTaskEnvelope(envelope)).toEqual([]);
    const first = reviewBlindSpec(request);
    expect(reviewBlindSpec(request)).toEqual(first);
    expect(first.schema_version).toBe(1);
    expect(first.execution_id).toBe(envelope.execution_id);
    expect(first.stage).toBe("spec-review");
    expect(first.observed_head_sha).toBe(envelope.repository.expected_head_sha);
    expect(first.inputs).toEqual(envelope.inputs);
    expect(first.summary.length).toBeGreaterThan(0);
    expect(first.status).toBe("scored");
    expect(first.candidate).toBe("A");
    expect(first.rubric_sha256).toBe("b".repeat(64));
    if (first.status !== "scored") throw new Error("expected scored");
    expect(first.prerequisite).toBeNull();
    expect(Object.keys(first.categories).sort()).toEqual(["clarity", "scope"]);
    for (const entry of Object.values(first.categories)) {
      expect(entry.score).toBeGreaterThanOrEqual(3);
      expect(entry.score).toBeLessThanOrEqual(4);
      expect(entry.evidence.length).toBeGreaterThan(0);
    }
    expect(first.findings).toEqual([]);
    expect(validateScoreResult(first)).toEqual([]);

    const changed = reviewBlindSpec({
      ...request,
      artifact: { ...request.artifact, digest: "c".repeat(64) },
    });
    expect(changed.status).toBe("scored");
    if (changed.status !== "scored") throw new Error("expected scored");
    expect(changed.categories).not.toEqual(first.categories);
    const moved = reviewBlindSpec({
      ...request,
      envelope: { ...envelope, execution_id: "exec-review-2" },
    });
    expect(moved.execution_id).toBe("exec-review-2");
  });

  test("the same artifact earns the same score under any candidate label", () => {
    const labeled = reviewBlindSpec(request);
    const relabeled = reviewBlindSpec({ ...request, candidateId: "c-0123456789abcdef" });
    expect(labeled.status).toBe("scored");
    expect(relabeled.status).toBe("scored");
    if (labeled.status !== "scored" || relabeled.status !== "scored") {
      throw new Error("expected scored");
    }
    const labeledScores = Object.fromEntries(
      Object.entries(labeled.categories).map(([id, entry]) => [id, entry.score]),
    );
    const relabeledScores = Object.fromEntries(
      Object.entries(relabeled.categories).map(([id, entry]) => [id, entry.score]),
    );
    expect(relabeledScores).toEqual(labeledScores);
    expect(relabeled.candidate).toBe("c-0123456789abcdef");
    expect(labeled.candidate).toBe("A");
  });

  test("emits a canonical blocked result with prerequisite and no categories/findings", () => {
    const blocked = reviewBlindSpec({
      ...request,
      artifact: { ...request.artifact, text: "   " },
    });
    expect(blocked.status).toBe("blocked");
    expect(blocked.prerequisite).toBe("artifact is empty");
    expect(Object.hasOwn(blocked, "categories")).toBe(false);
    expect(Object.hasOwn(blocked, "findings")).toBe(false);
    expect(validateScoreResult(blocked)).toEqual([]);
    const explicit = fakeBlockedScore(request, "missing specimen");
    expect(explicit.status).toBe("blocked");
    expect(explicit.prerequisite).toBe("missing specimen");
    expect(validateScoreResult(explicit)).toEqual([]);
  });

  test("the blind request shape has no producer or author metadata", () => {
    expect(Object.keys(request).sort()).toEqual([
      "artifact",
      "candidateId",
      "envelope",
      "rubric",
      "rubricSha256",
    ]);
    expect(request).not.toHaveProperty("harness");
    expect(request).not.toHaveProperty("model");
    expect(request).not.toHaveProperty("slot");
    expect(request).not.toHaveProperty("agent");
    expect(request).not.toHaveProperty("effort");
    expect(envelope.profile.name).toBe("patrol-spec-reviewer:spec-reviewer");
    const serialized = JSON.stringify(request);
    expect(serialized).not.toContain("patrol-analyst:analyst");
    expect(serialized).not.toContain("fake-model");
  });

  test("uses the supplied rubric digest rather than recomputing it", () => {
    const digest = "c".repeat(64);
    const result = reviewBlindSpec({ ...request, rubricSha256: digest });
    expect(result.rubric_sha256).toBe(digest);
  });

  test("no longer imports or emits the old patrol.score.v1 shape", () => {
    const source = readFileSync(
      join(import.meta.dir, "../../packages/harness/src/fake.ts"),
      "utf8",
    );
    expect(source).not.toContain("SCORE_SCHEMA");
    expect(source).not.toContain("patrol.score.v1");
    const result = reviewBlindSpec(request);
    expect(result).not.toHaveProperty("schema");
    expect(JSON.stringify(result)).not.toContain("patrol.score.v1");
    expect(validateScoreResult(result)).toEqual([]);
  });
});
