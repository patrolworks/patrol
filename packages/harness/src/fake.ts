/** Deterministic in-process fake harnesses for the Spec vertical; no spawn, no network. */

import { createHash } from "node:crypto";
import type { ProducerResult } from "../../contracts/src/index.ts";
import type { Rubric } from "../../kernel/src/rubrics.ts";
import { SCORE_SCHEMA } from "../../kernel/src/scoring.ts";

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
 * The complete input a blind reviewer receives: the candidate artifact, the rubric and an opaque candidate id.
 * There is deliberately no harness, model, effort, persona, token count, vendor or author memory in this shape.
 */
export interface BlindReviewRequest {
  candidateId: string;
  artifact: BlindArtifact;
  rubric: Rubric;
  rubricSha256: string;
}

export interface RawScoreFinding {
  category: string;
  severity: "blocking" | "major" | "minor";
  summary: string;
  location: string | null;
}

export interface RawScoreDraft {
  schema: typeof SCORE_SCHEMA;
  candidate: string;
  rubric_sha256: string;
  categories: Record<string, { score: number; evidence: string }>;
  findings: RawScoreFinding[];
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

/**
 * Score the artifact against the rubric deterministically. Every category gets 3 or 4 with concrete evidence,
 * derived from the artifact digest, candidate id and category id. The rubric digest is the one supplied by the
 * caller (the persisted receipt value), never recomputed here.
 */
export function reviewBlindSpec(request: BlindReviewRequest): RawScoreDraft {
  const categories: Record<string, { score: number; evidence: string }> = {};
  for (const category of request.rubric.categories) {
    const hash = fakeSha256(
      `patrol-fake-review:${request.artifact.digest}:${request.candidateId}:${category.id}`,
    );
    const score = 3 + (Number.parseInt(hash.slice(0, 2), 16) % 2);
    const evidence = `Fake blind reviewer checked ${request.artifact.kind} ${request.artifact.digest.slice(0, 12)} for candidate ${request.candidateId} on ${category.id}.`;
    categories[category.id] = { score, evidence };
  }
  return {
    schema: SCORE_SCHEMA,
    candidate: request.candidateId,
    rubric_sha256: request.rubricSha256,
    categories,
    findings: [],
  };
}
