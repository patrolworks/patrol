/** Deterministic in-process fake harnesses for the Spec vertical; no spawn, no network. */

import { createHash } from "node:crypto";
import {
  type InputRef,
  isReview,
  type ProducerResult,
  type ReviewStage,
  type ScoreResult,
  type TaskEnvelope,
} from "../../contracts/src/index.ts";
import type { Rubric } from "../../kernel/src/rubrics.ts";

export interface FakeProducerInput {
  key: string;
  repo: string;
  title: string;
  slot: string;
  executionId: string;
  skillsUsed?: readonly string[];
}

export interface FakeProducerOutput {
  result: ProducerResult;
  artifact: string;
  artifactKind: "spec";
  artifactFilename: "spec.md";
  headSha: string;
  tokens: number;
  latencySeconds: number;
}

export interface BlindArtifact {
  kind: "spec";
  digest: string;
  text: string;
}

/**
 * The complete input a blind reviewer receives: the candidate artifact, the rubric, an opaque candidate id and the
 * reviewer's own TaskEnvelope (identity, inputs and expected head). It carries no producer harness, model, effort,
 * persona, token count or author memory.
 */
export interface BlindReviewRequest {
  candidateId: string;
  artifact: BlindArtifact;
  rubric: Rubric;
  rubricSha256: string;
  envelope: TaskEnvelope;
}

export function fakeSha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/** A reproducible 40-hex repository head for fake runs, derived from the repository and card key. */
export function fakeRepositorySha(repo: string, key: string): string {
  return fakeSha256(`patrol-fake-repo:${repo}:${key}`).slice(0, 40);
}

export function fakeIssueNumber(key: string): number {
  return 1 + (Number.parseInt(fakeSha256(`patrol-fake-issue:${key}`).slice(0, 6), 16) % 9000);
}

export function fakeIssueDigest(key: string): string {
  return fakeSha256(`patrol-fake-issue-snapshot:${key}`);
}

export function fakeSpecArtifact(key: string, repo: string, title: string): string {
  return [
    "# Goal",
    "",
    `${title} (${key} in ${repo}).`,
    "",
    "# Requirements",
    "",
    `R1: Deliver "${title}" in ${repo} with a test that fails without the change.`,
    "R2: Keep the change small, deterministic and free of secrets or machine paths.",
    "",
    "# Acceptance",
    "",
    `A1: ${key} is implemented and covered by a test.`,
    "A2: The specification artifact digest is recorded in the persisted decision.",
    "",
  ].join("\n");
}

/**
 * Produce a specification deterministically from the card key, repo, title, slot and execution id.
 * The artifact text depends on key/repo/title (so it is meaningful and stable for the card); metrics include slot.
 */
export function produceFakeSpec(input: FakeProducerInput): FakeProducerOutput {
  const artifact = fakeSpecArtifact(input.key, input.repo, input.title);
  const headSha = fakeRepositorySha(input.repo, input.key);
  const metricHash = fakeSha256(
    `patrol-fake-producer:${input.key}:${input.repo}:${input.title}:${input.slot}`,
  );
  const tokens = 80 + (Number.parseInt(metricHash.slice(0, 4), 16) % 400);
  const latencySeconds = 1 + (Number.parseInt(metricHash.slice(4, 8), 16) % 15);
  const result: ProducerResult = {
    schema_version: 1,
    execution_id: input.executionId,
    stage: "spec",
    summary: `Draft specification for ${input.key}: ${input.title} (${input.repo}).`,
    observed_head_sha: headSha,
    inputs: [],
    outputs: [{ kind: "spec", filename: "spec.md" }],
    prerequisite: null,
    skills_used: [...(input.skillsUsed ?? [])],
    status: "succeeded",
    scope: [],
  };
  return {
    result,
    artifact,
    artifactKind: "spec",
    artifactFilename: "spec.md",
    headSha,
    tokens,
    latencySeconds,
  };
}

function wireIdentity(request: BlindReviewRequest): {
  schema_version: 1;
  execution_id: string;
  stage: ReviewStage;
  observed_head_sha: string;
  inputs: InputRef[];
  candidate: string;
  rubric_sha256: string;
} {
  const envelope = request.envelope;
  if (!isReview(envelope.stage)) {
    throw new Error("fake blind reviewer needs a review-stage envelope");
  }
  return {
    schema_version: 1,
    execution_id: envelope.execution_id,
    stage: envelope.stage,
    observed_head_sha: envelope.repository.expected_head_sha,
    inputs: envelope.inputs.map((input) => ({ ...input })),
    candidate: request.candidateId,
    rubric_sha256: request.rubricSha256,
  };
}

/** Canonical blocked ScoreResult wire document (no categories/findings keys). */
export function fakeBlockedScore(
  request: BlindReviewRequest,
  prerequisite = "artifact is empty",
): ScoreResult {
  return {
    ...wireIdentity(request),
    summary: `Fake blind reviewer blocked candidate ${request.candidateId}: ${prerequisite}.`,
    prerequisite,
    status: "blocked",
  };
}

/**
 * Score the artifact against the rubric deterministically. Every category gets 3 or 4 with concrete evidence,
 * derived from the artifact digest and category id only — never from the candidate id, so the same artifact
 * always earns the same score no matter which opaque label the round gave it. An empty artifact produces a
 * canonical blocked result with a prerequisite. The rubric digest and reviewer identity come from the request
 * (receipt/envelope), never recomputed or taken from the producer.
 */
export function reviewBlindSpec(request: BlindReviewRequest): ScoreResult {
  if (request.artifact.text.trim().length === 0) return fakeBlockedScore(request);
  const categories: Record<string, { score: number; evidence: string }> = {};
  for (const category of request.rubric.categories) {
    const hash = fakeSha256(`patrol-fake-review:${request.artifact.digest}:${category.id}`);
    const score = 3 + (Number.parseInt(hash.slice(0, 2), 16) % 2);
    const evidence = `Fake blind reviewer checked ${request.artifact.kind} ${request.artifact.digest.slice(0, 12)} for candidate ${request.candidateId} on ${category.id}.`;
    categories[category.id] = { score, evidence };
  }
  return {
    ...wireIdentity(request),
    summary: `Fake blind reviewer scored candidate ${request.candidateId} against ${request.rubric.categories.length} categories.`,
    prerequisite: null,
    status: "scored",
    categories,
    findings: [],
  };
}
