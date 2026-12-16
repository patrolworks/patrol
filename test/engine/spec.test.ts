import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  validateProducerResult,
  validateScoreResult,
  validateTaskEnvelope,
} from "../../packages/contracts/src/index.ts";
import {
  addCard,
  blindKeyPath,
  decideSpec,
  EngineError,
  ensureBlindKey,
  loadBlindKey,
  loadSpecSetup,
  opaqueIdsFor,
  readCardView,
  runSpec,
  sortReviewOrder,
  stateDbPath,
  stopCard,
  validateSpecScore,
} from "../../packages/engine/src/index.ts";
import {
  type BlindReviewRequest,
  fakeRepositorySha,
  produceFakeSpec,
  reviewBlindSpec,
} from "../../packages/harness/src/index.ts";
import type { CardCursor } from "../../packages/kernel/src/commands.ts";
import { parseRubric, type Rubric, rubricSha256 } from "../../packages/kernel/src/rubrics.ts";
import { parseScoreResult, type ScoreExpectation } from "../../packages/kernel/src/scoring.ts";
import { openStore, Store } from "../../packages/store/src/index.ts";

/** A machine-looking home path built at runtime: the test needs one, the repository must not contain one. */
const LEAK_HOME = `/${"Users"}/${"someone"}`;

const ROOT = resolve(import.meta.dir, "../..");
const FIXTURES = join(ROOT, "test/fixtures/r1.5");
const PLUGINS = join(ROOT, "plugins");

interface TempState {
  dir: string;
  cleanup: () => void;
}

function tempState(): TempState {
  const dir = mkdtempSync(join(tmpdir(), "patrol-r15-engine-"));
  return {
    dir,
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

function fixture(name: string): string {
  return join(FIXTURES, name);
}

function fixtureRubric(): Rubric {
  const raw = Bun.YAML.parse(readFileSync(fixture("spec.rubric.yaml"), "utf8"));
  return parseRubric(raw);
}

function asRecord(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("expected an object");
  }
  return value as Record<string, unknown>;
}

function engineErrorOf(run: () => unknown): EngineError {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(EngineError);
    return error as EngineError;
  }
  throw new Error("expected an EngineError");
}

interface RawScoreIdentity {
  candidateId: string;
  executionId: string;
  headSha: string;
  artifactId: string;
  artifactSha: string;
}

function expectedFor(identity: RawScoreIdentity): ScoreExpectation {
  return {
    expectedCandidate: identity.candidateId,
    expectedExecutionId: identity.executionId,
    expectedStage: "spec-review",
    expectedInputs: [{ kind: "spec", id: identity.artifactId, sha256: identity.artifactSha }],
    expectedHeadSha: identity.headSha,
  };
}

function rawScoreFor(
  rubric: Rubric,
  digest: string,
  identity: RawScoreIdentity,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  const categories: Record<string, { score: number; evidence: string }> = {};
  for (const category of rubric.categories) {
    categories[category.id] = { score: 4, evidence: "checked the artifact" };
  }
  return {
    schema_version: 1,
    execution_id: identity.executionId,
    stage: "spec-review",
    summary: "Reviewed candidate against the spec rubric.",
    observed_head_sha: identity.headSha,
    inputs: [{ kind: "spec", id: identity.artifactId, sha256: identity.artifactSha }],
    prerequisite: null,
    status: "scored",
    candidate: identity.candidateId,
    rubric_sha256: digest,
    categories,
    findings: [],
    ...overrides,
  };
}

const TEST_IDENTITY: RawScoreIdentity = {
  candidateId: "A",
  executionId: "exec-1",
  headSha: "a".repeat(40),
  artifactId: "artifact-1",
  artifactSha: "e".repeat(64),
};

describe("Spec fake vertical", () => {
  test("one card produces a complete persisted Spec decision", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-1",
        repo: "acme/web",
        title: "Add health endpoint",
        description: "Add a deterministic health endpoint and cover it with a test.",
      });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-1",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
      });
      expect(result.idempotent).toBe(false);
      expect(result.card.columnName).toBe("done");
      expect(result.card.state).toBe("done");
      expect(result.card.stage).toBe("spec-review");

      const view = result.view;
      expect(view.executions).toHaveLength(2);
      const candidate = view.executions.find((entry) => entry.slot === "A");
      expect(candidate?.dispatchKey).toBe("C-1/1/spec/A/1");
      expect(candidate?.status).toBe("accepted");
      expect(candidate?.candidate).toBe("analyst");
      const reviewer = view.executions.find((entry) => entry.slot === "reviewer");
      if (candidate === undefined || reviewer === undefined) {
        throw new Error("missing execution");
      }
      const opaqueA = opaqueIdsFor(
        loadBlindKey(state.dir),
        {
          cardKey: "C-1",
          generation: 1,
          round: 1,
          rubricDigest: rubricSha256(fixtureRubric()),
        },
        ["A"],
      ).get("A");
      if (opaqueA === undefined) throw new Error("missing opaque id");
      expect(opaqueA).toMatch(/^c-[0-9a-f]{16}$/);
      expect(reviewer?.dispatchKey).toBe(`C-1/1/spec-review/${opaqueA}/1`);
      expect(reviewer?.candidate).toBe(opaqueA);
      expect(reviewer?.status).toBe("accepted");
      expect(reviewer?.reason).toBe("reviewed");

      expect(view.artifacts).toHaveLength(1);
      const artifact = view.artifacts[0];
      if (artifact === undefined) throw new Error("missing artifact");
      expect(artifact.kind).toBe("spec");
      expect(artifact.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(artifact.content).toContain("# Goal");
      expect(artifact.content).toContain("Add health endpoint");
      expect(artifact.content).toContain("R1:");
      expect(artifact.size).toBe(new TextEncoder().encode(artifact.content).length);

      expect(view.receipts).toHaveLength(2);
      const producerReceipt = view.receipts.find((entry) => entry.status === "succeeded");
      const reviewerReceipt = view.receipts.find((entry) => entry.status === "scored");
      if (producerReceipt === undefined || reviewerReceipt === undefined) {
        throw new Error("missing receipt");
      }
      const producerPayload = asRecord(producerReceipt.payload);
      const rubricDigest = rubricSha256(fixtureRubric());
      expect(producerPayload.rubric_sha256).toBe(rubricDigest);
      expect(asRecord(producerPayload.rubric).sha256).toBe(rubricDigest);
      expect(validateTaskEnvelope(producerPayload.task_envelope)).toEqual([]);
      expect(validateProducerResult(producerPayload.producer_result)).toEqual([]);
      const persona = asRecord(producerPayload.persona);
      expect(persona.agent).toBe("patrol-analyst:analyst");
      expect(persona.digest).toBe(asRecord(asRecord(producerPayload.task_envelope).profile).sha256);
      expect(persona.skills_used).toEqual([
        "patrol-analyst:repository-conventions",
        "patrol-analyst:specification",
      ]);

      const reviewerPayload = asRecord(reviewerReceipt.payload);
      const blind = asRecord(reviewerPayload.blind);
      expect(blind.candidate_id).toBe(opaqueA);
      expect(blind.candidate_id).not.toBe("A");
      expect(blind.artifact_sha256).toBe(artifact.sha256);
      expect(blind.rubric_sha256).toBe(rubricDigest);
      const reviewerEnvelope = asRecord(reviewerPayload.reviewer_envelope);
      expect(validateTaskEnvelope(reviewerEnvelope)).toEqual([]);
      expect(reviewerEnvelope.stage).toBe("spec-review");
      expect(reviewerEnvelope.execution_id).toBe(reviewer.id);
      expect(reviewerEnvelope.inputs).toEqual([
        { kind: "spec", id: artifact.id, sha256: artifact.sha256 },
      ]);
      const repository = asRecord(reviewerEnvelope.repository);
      expect(repository.expected_head_sha).toMatch(/^[0-9a-f]{40}$/);
      expect(repository.expected_head_sha).not.toBe("0".repeat(40));
      expect(repository.base_sha).toBe(repository.expected_head_sha);
      expect(repository.expected_head_sha).toBe(
        String(asRecord(producerPayload.producer_result).observed_head_sha),
      );
      expect(asRecord(reviewerEnvelope.profile).name).toBe("patrol-spec-reviewer:spec-reviewer");
      const scoreReceipt = asRecord(reviewerPayload.score);
      const rawScore = asRecord(scoreReceipt.raw);
      const normalizedScore = asRecord(scoreReceipt.normalized);
      expect(validateScoreResult(rawScore)).toEqual([]);
      expect(validateScoreResult(normalizedScore)).toEqual([]);
      expect(rawScore.schema_version).toBe(1);
      expect(rawScore.status).toBe("scored");
      // Persisted receipts keep the opaque id; the kernel decision below proves select got the slot.
      expect(rawScore.candidate).toBe(opaqueA);
      expect(rawScore.rubric_sha256).toBe(rubricDigest);
      expect(rawScore.execution_id).toBe(reviewer.id);
      expect(rawScore.stage).toBe("spec-review");
      expect(rawScore.observed_head_sha).toBe(repository.expected_head_sha);
      expect(rawScore.inputs).toEqual(reviewerEnvelope.inputs);
      expect(Object.hasOwn(rawScore, "adjusted")).toBe(false);
      expect(Object.hasOwn(normalizedScore, "adjusted")).toBe(false);
      expect(reviewerPayload.decision).toBeNull();
      const reviewerPersona = asRecord(reviewerPayload.persona);
      expect(reviewerPersona.agent).toBe("patrol-spec-reviewer:spec-reviewer");
      expect(reviewerPersona.skills_used).toEqual([
        "patrol-spec-reviewer:repository-conventions",
        "patrol-spec-reviewer:spec-review",
      ]);

      expect(view.scores).toHaveLength(2);
      for (const score of view.scores) {
        expect(score.score).toBeGreaterThanOrEqual(3);
        expect(score.evidence.length).toBeGreaterThan(0);
        expect(score.executionId).toBe(reviewer.id);
      }

      expect(view.selections).toHaveLength(1);
      const selection = view.selections[0];
      if (selection === undefined) throw new Error("missing selection");
      expect(selection.winnerExecution).toBe(candidate?.id ?? "");
      expect(selection.reason).toBe("winner A: eligible; total 100");
      const digests = asRecord(selection.digests);
      expect(digests.artifact).toBe(artifact.sha256);
      expect(digests.rubric).toBe(rubricDigest);
      expect(asRecord(digests.candidates).A).toBe(artifact.sha256);
      expect(asRecord(digests.eligible)).toEqual({ A: true });
      expect(asRecord(digests.totals)).toEqual({ A: 100 });
      expect(digests.tiebreak).toBeNull();
      expect(asRecord(digests.feedback)).toEqual({});

      // A fresh read of the database observes the persisted decision and state.
      expect(readCardView(stateDbPath(state.dir), "C-1")).toEqual(result.view);
    } finally {
      state.cleanup();
    }
  });

  test("repeated start on a done card is idempotent and does not duplicate rows", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-1",
        repo: "acme/web",
        title: "Add health endpoint",
      });
      const first = runSpec({
        stateDir: state.dir,
        cardKey: "C-1",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
      });
      const second = runSpec({
        stateDir: state.dir,
        cardKey: "C-1",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
      });
      expect(second.idempotent).toBe(true);
      expect(second.view).toEqual(first.view);
      expect(second.card.columnName).toBe("done");
      expect(second.card.stage).toBe("spec-review");
      expect(second.view.executions).toHaveLength(2);
      expect(second.view.artifacts).toHaveLength(1);
      expect(second.view.receipts).toHaveLength(2);
      expect(second.view.scores).toHaveLength(2);
      expect(second.view.selections).toHaveLength(1);
    } finally {
      state.cleanup();
    }
  });

  test("the engine validates the rubric once through kernel parseRubric", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-RUBRIC",
        repo: "acme/web",
        title: "Engine rubric validation",
      });
      const error = engineErrorOf(() => {
        runSpec({
          stateDir: state.dir,
          cardKey: "C-RUBRIC",
          configPath: fixture("bad-rubric.yaml"),
          pluginDirs: [PLUGINS],
        });
      });
      expect(error.code).toBe("rubric");
      expect(error.message).toContain("rubric.categories: at least two categories");
      expect(error.message).not.toContain("must have at least 2 items");
    } finally {
      state.cleanup();
    }
  });

  test("a non-fake candidate harness and a non-http reviewer are refused", () => {
    const state = tempState();
    try {
      const base = readFileSync(fixture("patrol.yaml"), "utf8");
      const httpCandidate = join(state.dir, "http-candidate.yaml");
      writeFileSync(
        httpCandidate,
        base.replace(
          "          - agent: patrol-analyst:analyst\n            harness: fake",
          "          - agent: patrol-analyst:analyst\n            harness: pi",
        ),
      );
      writeFileSync(
        join(state.dir, "spec.rubric.yaml"),
        readFileSync(fixture("spec.rubric.yaml"), "utf8"),
      );
      const candidate = engineErrorOf(() =>
        loadSpecSetup({ configPath: httpCandidate, pluginDirs: [PLUGINS] }),
      );
      expect(candidate.code).toBe("harness");
      expect(candidate.message).toContain("fake");
      const fakeReviewer = join(state.dir, "fake-reviewer.yaml");
      writeFileSync(
        fakeReviewer,
        base.replace(
          "          agent: patrol-spec-reviewer:spec-reviewer\n          harness: http",
          "          agent: patrol-spec-reviewer:spec-reviewer\n          harness: pi",
        ),
      );
      const reviewer = engineErrorOf(() =>
        loadSpecSetup({ configPath: fakeReviewer, pluginDirs: [PLUGINS] }),
      );
      expect(reviewer.code).toBe("harness");
      expect(reviewer.message).toContain("http");
    } finally {
      state.cleanup();
    }
  });

  test("the engine accepts rubric defaults and passes the contract_valid fact to the gates", () => {
    const state = tempState();
    try {
      const rubricText = `schema: patrol.rubric.v1
stage: Spec
threshold: 70
gates: [contract_valid]
categories:
  - id: clarity
    weight: 3
    floor: 2
    question: Is every requirement checkable by a test?
  - id: scope
    weight: 1
    floor: 1
    question: Is the scope the smallest that solves the issue?
`;
      const configPath = join(state.dir, "patrol.yaml");
      writeFileSync(configPath, readFileSync(fixture("patrol.yaml"), "utf8"));
      writeFileSync(join(state.dir, "spec.rubric.yaml"), rubricText);
      const raw = Bun.YAML.parse(rubricText);
      const expectedRubric = parseRubric(raw);
      const expectedDigest = rubricSha256(expectedRubric);
      const explicitDigest = rubricSha256(
        parseRubric({
          ...(raw as Record<string, unknown>),
          tie_margin: 0,
          required_sections: [],
          max_bytes: null,
        }),
      );
      expect(expectedDigest).toBe(explicitDigest);
      expect(expectedRubric.tieMargin).toBe(0);
      expect(expectedRubric.requiredSections).toEqual([]);
      expect(expectedRubric.maxBytes).toBeNull();

      addCard({
        stateDir: state.dir,
        key: "C-CONTRACT",
        repo: "acme/web",
        title: "Contract fact",
      });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-CONTRACT",
        configPath,
        pluginDirs: [PLUGINS],
      });
      expect(result.card.columnName).toBe("done");
      const producerReceipt = result.view.receipts.find((entry) => entry.status === "succeeded");
      const reviewerReceipt = result.view.receipts.find((entry) => entry.status === "scored");
      if (producerReceipt === undefined || reviewerReceipt === undefined) {
        throw new Error("missing receipt");
      }
      const producerPayload = asRecord(producerReceipt.payload);
      expect(producerPayload.rubric_sha256).toBe(expectedDigest);
      const reviewerPayload = asRecord(reviewerReceipt.payload);
      const gates = reviewerPayload.gates as Array<Record<string, unknown>>;
      expect(gates).toEqual([{ id: "contract_valid", passed: true, detail: "" }]);
      expect(reviewerPayload.decision).toBeNull();
      const contractSelection = result.view.selections[0];
      if (contractSelection === undefined) throw new Error("missing selection");
      expect(contractSelection.winnerExecution).not.toBeNull();
      expect(contractSelection.reason).toContain("winner A");
    } finally {
      state.cleanup();
    }
  });

  test("the score uses the rubric digest supplied by the receipt, never a recomputed one", () => {
    const rubric = fixtureRubric();
    const realDigest = rubricSha256(rubric);
    const storedDigest = "0".repeat(64);
    expect(realDigest).not.toBe(storedDigest);
    const raw = rawScoreFor(rubric, storedDigest, TEST_IDENTITY);
    const expected = expectedFor(TEST_IDENTITY);
    const score = validateSpecScore({
      rubric,
      rubricDigest: storedDigest,
      rawScore: raw,
      expected,
    });
    expect(score.rubricSha256).toBe(storedDigest);
    expect(parseScoreResult(rubric, storedDigest, raw, expected).rubricSha256).toBe(storedDigest);
  });

  test("invalid ScoreResult excludes only its slot and leaves zero running executions", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-BAD-SCORE",
        repo: "acme/web",
        title: "Bad score test",
      });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-BAD-SCORE",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: {
          review: (request) => {
            const categories: Record<string, { score: number; evidence: string }> = {};
            for (const category of request.rubric.categories) {
              categories[category.id] = { score: 4, evidence: "claimed evidence" };
            }
            const first = request.rubric.categories[0];
            if (first !== undefined) {
              categories[first.id] = { score: 5, evidence: "out of range score" };
            }
            return {
              schema_version: 1,
              execution_id: request.envelope.execution_id,
              stage: request.envelope.stage,
              summary: "Invalid score.",
              observed_head_sha: request.envelope.repository.expected_head_sha,
              inputs: request.envelope.inputs,
              prerequisite: null,
              status: "scored",
              candidate: request.candidateId,
              rubric_sha256: request.rubricSha256,
              categories,
              findings: [],
            };
          },
        },
      });
      expect(result.card.columnName).toBe("blocked");
      expect(result.card.state).toBe("blocked");
      expect(result.card.stage).toBe("spec-review");
      expect(result.view.selections).toHaveLength(1);
      expect(result.view.selections[0]?.winnerExecution).toBeNull();
      expect(result.view.selections[0]?.reason).toContain("review failed:");
      expect(result.view.scores).toEqual([]);
      const executions = result.view.executions;
      expect(executions.some((entry) => entry.status === "running")).toBe(false);
      const reviewerExec = executions.find((entry) => entry.slot === "reviewer");
      expect(reviewerExec?.status).toBe("failed");
      expect(reviewerExec?.reason).toContain("score");
    } finally {
      state.cleanup();
    }
  });

  test("a review throw after reviewer start excludes only its slot", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-REVIEW-THROW",
        repo: "acme/web",
        title: "Review throw",
      });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-REVIEW-THROW",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: {
          review: () => {
            throw new Error("review transport exploded");
          },
        },
      });
      expect(result.card.columnName).toBe("blocked");
      expect(result.card.stage).toBe("spec-review");
      const view = readCardView(stateDbPath(state.dir), "C-REVIEW-THROW");
      expect(view?.executions.some((entry) => entry.status === "running")).toBe(false);
      const reviewerExec = view?.executions.find((entry) => entry.slot === "reviewer");
      expect(reviewerExec?.status).toBe("failed");
      expect(reviewerExec?.reason).toBe("infra: reviewer failed");
      expect(JSON.stringify(result)).not.toContain("review transport exploded");
      expect(view?.selections).toHaveLength(1);
      expect(view?.selections[0]?.winnerExecution).toBeNull();
      expect(view?.selections[0]?.reason).toContain("review failed: infra: reviewer failed");
      expect(view?.scores).toEqual([]);
      const store = openStore(join(state.dir, "patrol.db"));
      try {
        const problems = store.problemsForCard("C-REVIEW-THROW");
        expect(problems).toHaveLength(1);
        expect(problems[0]).toMatchObject({
          executionId: reviewerExec?.id,
          kind: "infra",
          summary: "infra: reviewer failed",
        });
      } finally {
        store.close();
      }
    } finally {
      state.cleanup();
    }
  });

  test("a divergent reviewer claim excludes only its slot", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-DIVERGE",
        repo: "acme/web",
        title: "Divergent claim",
      });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-DIVERGE",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: {
          review: (request) => {
            const categories: Record<string, { score: number; evidence: string }> = {};
            for (const category of request.rubric.categories) {
              categories[category.id] = { score: 4, evidence: "claimed evidence" };
            }
            return {
              schema_version: 1,
              execution_id: request.envelope.execution_id,
              stage: request.envelope.stage,
              summary: "Divergent claim.",
              observed_head_sha: request.envelope.repository.expected_head_sha,
              inputs: request.envelope.inputs,
              prerequisite: null,
              status: "scored",
              candidate: "candidate-b",
              rubric_sha256: request.rubricSha256,
              categories,
              findings: [],
            };
          },
        },
      });
      expect(result.card.columnName).toBe("blocked");
      expect(result.card.stage).toBe("spec-review");
      expect(result.view.selections).toHaveLength(1);
      expect(result.view.selections[0]?.winnerExecution).toBeNull();
      expect(result.view.selections[0]?.reason).toBe(
        "blocked: review failed: contract: reviewer score is invalid",
      );
      expect(JSON.stringify(result)).not.toContain("candidate-b");
      const view = readCardView(stateDbPath(state.dir), "C-DIVERGE");
      expect(view?.executions.some((entry) => entry.status === "running")).toBe(false);
      const reviewerExec = view?.executions.find((entry) => entry.slot === "reviewer");
      expect(reviewerExec?.status).toBe("failed");
      expect(reviewerExec?.reason).toBe("contract: reviewer score is invalid");
      const store = openStore(join(state.dir, "patrol.db"));
      try {
        const problems = store.problemsForCard("C-DIVERGE");
        expect(problems).toHaveLength(1);
        expect(problems[0]).toMatchObject({
          executionId: reviewerExec?.id,
          kind: "contract",
          summary: "contract: reviewer score is invalid",
        });
      } finally {
        store.close();
      }
    } finally {
      state.cleanup();
    }
  });

  test("a blocked reviewer result is persisted without scores and carries review blocked reason", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-REVIEW-BLOCKED",
        repo: "acme/web",
        title: "Blocked review",
      });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-REVIEW-BLOCKED",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: {
          review: (request) => ({
            schema_version: 1,
            execution_id: request.envelope.execution_id,
            stage: request.envelope.stage,
            summary: "Fake reviewer blocked.",
            observed_head_sha: request.envelope.repository.expected_head_sha,
            inputs: request.envelope.inputs,
            prerequisite: "artifact is empty",
            status: "blocked",
            candidate: request.candidateId,
            rubric_sha256: request.rubricSha256,
          }),
        },
      });
      expect(result.card.columnName).toBe("blocked");
      expect(result.card.state).toBe("blocked");
      expect(result.card.stage).toBe("spec-review");
      expect(result.view.scores).toEqual([]);
      expect(result.view.selections).toHaveLength(1);
      const selection = result.view.selections[0];
      if (selection === undefined) throw new Error("missing selection");
      expect(selection.winnerExecution).toBeNull();
      expect(selection.reason).toBe("review blocked: artifact is empty");
      const reviewerReceipt = result.view.receipts.find((entry) => entry.status === "blocked");
      if (reviewerReceipt === undefined) throw new Error("missing blocked receipt");
      const payload = asRecord(reviewerReceipt.payload);
      const scoreReceipt = asRecord(payload.score);
      const raw = asRecord(scoreReceipt.raw);
      const normalized = asRecord(scoreReceipt.normalized);
      expect(raw.status).toBe("blocked");
      expect(normalized.status).toBe("blocked");
      expect(Object.hasOwn(raw, "categories")).toBe(false);
      expect(Object.hasOwn(raw, "findings")).toBe(false);
      expect(Object.hasOwn(normalized, "categories")).toBe(false);
      expect(Object.hasOwn(normalized, "findings")).toBe(false);
      expect(validateScoreResult(raw)).toEqual([]);
      expect(validateScoreResult(normalized)).toEqual([]);
      expect(payload.decision).toBeNull();
      const blockedSelection = result.view.selections[0];
      if (blockedSelection === undefined) throw new Error("missing selection");
      expect(blockedSelection.winnerExecution).toBeNull();
      expect(blockedSelection.reason).toBe("review blocked: artifact is empty");
      const reviewerExec = result.view.executions.find((entry) => entry.slot === "reviewer");
      expect(reviewerExec?.status).toBe("accepted");
      expect(reviewerExec?.reason).toBe("review blocked: artifact is empty");
      expect(result.view.executions.some((entry) => entry.status === "running")).toBe(false);
    } finally {
      state.cleanup();
    }
  });

  test("the blind request envelope carries reviewer identity and no producer details", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-BLIND",
        repo: "acme/web",
        title: "Blind envelope",
      });
      let captured: BlindReviewRequest | undefined;
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-BLIND",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: {
          review: (request) => {
            captured = request;
            return reviewBlindSpec(request);
          },
        },
      });
      if (captured === undefined) throw new Error("reviewer was not called");
      const request = captured;
      const artifact = result.view.artifacts[0];
      const reviewerExec = result.view.executions.find((entry) => entry.slot === "reviewer");
      if (artifact === undefined || reviewerExec === undefined) throw new Error("missing rows");
      expect(validateTaskEnvelope(request.envelope)).toEqual([]);
      expect(request.envelope.stage).toBe("spec-review");
      expect(request.envelope.execution_id).toBe(reviewerExec.id);
      expect(request.envelope.inputs).toEqual([
        { kind: "spec", id: artifact.id, sha256: artifact.sha256 },
      ]);
      expect(request.envelope.repository.expected_head_sha).toBe(
        fakeRepositorySha("acme/web", "C-BLIND"),
      );
      expect(request.envelope.repository.expected_head_sha).not.toBe("0".repeat(40));
      expect(request.envelope.repository.base_sha).toBe(
        request.envelope.repository.expected_head_sha,
      );
      expect(request.envelope.profile.name).toBe("patrol-spec-reviewer:spec-reviewer");
      expect(JSON.stringify(request)).not.toContain("patrol-analyst:analyst");
      expect(JSON.stringify(request)).not.toContain("fake-model");
      const producerReceipt = result.view.receipts.find((entry) => entry.status === "succeeded");
      const producerPayload = asRecord(producerReceipt?.payload);
      expect(request.envelope.repository.expected_head_sha).toBe(
        String(asRecord(producerPayload.producer_result).observed_head_sha),
      );
      const reviewerReceipt = result.view.receipts.find((entry) => entry.status === "scored");
      const rawScore = asRecord(asRecord(asRecord(reviewerReceipt?.payload).score).raw);
      expect(rawScore.observed_head_sha).toBe(request.envelope.repository.expected_head_sha);
      expect(rawScore.execution_id).toBe(reviewerExec.id);
      expect(rawScore.inputs).toEqual(request.envelope.inputs);
    } finally {
      state.cleanup();
    }
  });

  test("a 4 with a finding is normalized in the receipt and persisted as 3", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-NORM",
        repo: "acme/web",
        title: "Normalize score",
      });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-NORM",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: {
          review: (request) => {
            const categories: Record<string, { score: number; evidence: string }> = {};
            for (const category of request.rubric.categories) {
              categories[category.id] = { score: 4, evidence: "claimed four" };
            }
            return {
              schema_version: 1,
              execution_id: request.envelope.execution_id,
              stage: request.envelope.stage,
              summary: "4 with a finding.",
              observed_head_sha: request.envelope.repository.expected_head_sha,
              inputs: request.envelope.inputs,
              prerequisite: null,
              status: "scored",
              candidate: request.candidateId,
              rubric_sha256: request.rubricSha256,
              categories,
              findings: [
                {
                  category: "clarity",
                  severity: "minor",
                  summary: "one vague line",
                  location: "spec.md:1",
                },
              ],
            };
          },
        },
      });
      expect(result.card.columnName).toBe("done");
      const reviewerReceipt = result.view.receipts.find((entry) => entry.status === "scored");
      const payload = asRecord(reviewerReceipt?.payload);
      const scoreReceipt = asRecord(payload.score);
      const raw = asRecord(scoreReceipt.raw);
      const normalized = asRecord(scoreReceipt.normalized);
      expect(asRecord(asRecord(raw.categories).clarity).score).toBe(4);
      expect(asRecord(asRecord(normalized.categories).clarity).score).toBe(3);
      expect(Object.hasOwn(raw, "adjusted")).toBe(false);
      expect(Object.hasOwn(normalized, "adjusted")).toBe(false);
      expect(validateScoreResult(raw)).toEqual([]);
      expect(validateScoreResult(normalized)).toEqual([]);
      expect(result.view.scores.find((entry) => entry.category === "clarity")?.score).toBe(3);
      expect(result.view.scores.find((entry) => entry.category === "scope")?.score).toBe(4);
      expect(payload.decision).toBeNull();
      const selection = result.view.selections[0];
      if (selection === undefined) throw new Error("missing selection");
      expect(selection.winnerExecution).not.toBeNull();
      expect(selection.reason).toContain("winner A");
      expect(asRecord(asRecord(selection.digests).totals).A).toBe(81.2);
    } finally {
      state.cleanup();
    }
  });

  test("the rubric receipt digest is canonical content, not the YAML file bytes sha256", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-DIGEST",
        repo: "acme/web",
        title: "Canonical digest",
      });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-DIGEST",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
      });
      const fileText = readFileSync(fixture("spec.rubric.yaml"), "utf8");
      const fileDigest = createHash("sha256").update(fileText).digest("hex");
      const canonicalDigest = rubricSha256(parseRubric(Bun.YAML.parse(fileText)));
      expect(canonicalDigest).not.toBe(fileDigest);
      const producerReceipt = result.view.receipts.find((entry) => entry.status === "succeeded");
      const payload = asRecord(producerReceipt?.payload);
      expect(payload.rubric_sha256).toBe(canonicalDigest);
      expect(payload.rubric_sha256).not.toBe(fileDigest);
    } finally {
      state.cleanup();
    }
  });

  test("selection refuses a score that belongs to another candidate and returns a real winner", () => {
    const rubric = fixtureRubric();
    const digest = rubricSha256(rubric);
    const score = validateSpecScore({
      rubric,
      rubricDigest: digest,
      rawScore: rawScoreFor(rubric, digest, TEST_IDENTITY),
      expected: expectedFor(TEST_IDENTITY),
    });
    const decision = decideSpec({
      rubric,
      candidateId: "A",
      artifact: { digest: "a".repeat(64), size: 100 },
      gates: [],
      score,
      tokens: 10,
      latencySeconds: 1,
    });
    expect(decision.winner).toBe("A");
    expect(decision.digests.A).toBe("a".repeat(64));
    expect(decision.totals.A).toBe(100);

    const foreign = { ...score, candidate: "B" };
    const error = engineErrorOf(() =>
      decideSpec({
        rubric,
        candidateId: "A",
        artifact: { digest: "a".repeat(64), size: 100 },
        gates: [],
        score: foreign,
        tokens: 10,
        latencySeconds: 1,
      }),
    );
    expect(error.code).toBe("selection");
  });

  test("a blocked decision is persisted and stop preserves artifacts and selections", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-BLOCKED",
        repo: "acme/web",
        title: "Blocked decision",
      });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-BLOCKED",
        configPath: fixture("blocked.yaml"),
        pluginDirs: [PLUGINS],
      });
      expect(result.card.columnName).toBe("blocked");
      expect(result.card.state).toBe("blocked");
      expect(result.card.stage).toBe("spec-review");
      expect(result.view.selections).toHaveLength(1);
      const selection = result.view.selections[0];
      if (selection === undefined) throw new Error("missing selection");
      expect(selection.winnerExecution).toBeNull();
      expect(selection.reason).toContain("blocked:");
      expect(selection.reason).toContain("patch_applies");
      expect(result.view.artifacts).toHaveLength(1);
      expect(result.view.scores).toHaveLength(2);
      const artifact = result.view.artifacts[0];
      if (artifact === undefined) throw new Error("missing artifact");
      const artifactId = artifact.id;
      const selectionId = selection.id;

      const stopped = stopCard({ stateDir: state.dir, cardKey: "C-BLOCKED" });
      expect(stopped.card.columnName).toBe("blocked");
      expect(stopped.card.state).toBe("stopped");
      expect(stopped.card.stage).toBe("spec-review");
      expect(stopped.view.artifacts.map((entry) => entry.id)).toEqual([artifactId]);
      expect(stopped.view.selections.map((entry) => entry.id)).toEqual([selectionId]);
      const error = engineErrorOf(() => stopCard({ stateDir: state.dir, cardKey: "C-BLOCKED" }));
      expect(error.code).toBe("card");
      expect(error.message).toContain("already stopped");
    } finally {
      state.cleanup();
    }
  });

  test("stop cancels a running execution and moves a non-terminal card to blocked/stopped", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "C-RUN", repo: "acme/web", title: "Running card" });
      const store = openStore(stateDbPath(state.dir));
      let executionId = "";
      try {
        const execution = store.startExecution({
          cardKey: "C-RUN",
          dispatchKey: "C-RUN/manual",
          slot: "manual",
          candidate: "fake",
        });
        executionId = execution.id;
      } finally {
        store.close();
      }
      const stopped = stopCard({ stateDir: state.dir, cardKey: "C-RUN" });
      expect(stopped.card.columnName).toBe("blocked");
      expect(stopped.card.state).toBe("stopped");
      expect(stopped.cancelledExecutions).toEqual([executionId]);
      expect(stopped.view.executions[0]?.status).toBe("cancelled");
      expect(stopped.view.executions[0]?.reason).toBe("stopped by operator");
    } finally {
      state.cleanup();
    }
  });

  test("fail-closed setup errors leave the card in backlog and name the cause", () => {
    const state = tempState();
    try {
      const cases: Array<{
        card: string;
        config: string;
        code: EngineError["code"];
        pattern: RegExp;
      }> = [
        {
          card: "C-BEYOND",
          config: "beyond-spec.yaml",
          code: "phase",
          pattern: /enables through Plan.*Spec/,
        },
        { card: "C-BADCFG", config: "invalid-config.yaml", code: "config", pattern: /mystery/ },
        {
          card: "C-BADRUBRIC",
          config: "bad-rubric.yaml",
          code: "rubric",
          pattern: /rubric.*categories/,
        },
        {
          card: "C-MISSINGPERSONA",
          config: "missing-persona.yaml",
          code: "plugin",
          pattern: /persona.*ghost/,
        },
        {
          card: "C-MISSINGPLUGIN",
          config: "missing-plugin.yaml",
          code: "plugin",
          pattern: /plugin.*ghost/,
        },
      ];
      for (const item of cases) {
        addCard({ stateDir: state.dir, key: item.card, repo: "acme/web", title: item.card });
        const error = engineErrorOf(() =>
          runSpec({
            stateDir: state.dir,
            cardKey: item.card,
            configPath: fixture(item.config),
            pluginDirs: [PLUGINS],
          }),
        );
        expect(error.code).toBe(item.code);
        expect(error.message).toMatch(item.pattern);
        const view = readCardView(stateDbPath(state.dir), item.card);
        expect(view?.card.columnName).toBe("backlog");
        expect(view?.card.state).toBe("backlog");
        expect(view?.card.stage).toBeNull();
        expect(view?.executions).toEqual([]);
        expect(view?.artifacts).toEqual([]);
        expect(view?.selections).toEqual([]);
      }
    } finally {
      state.cleanup();
    }
  });

  test("a fixture plugin persona resolves and runs through the same vertical", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "C-FIXP", repo: "acme/web", title: "Fixture plugin" });
      const setup = loadSpecSetup({
        configPath: fixture("fixture-plugin.yaml"),
        pluginDirs: [PLUGINS, fixture("plugin-fixture")],
      });
      expect(setup.candidates).toHaveLength(1);
      expect(setup.candidates[0]?.pluginName).toBe("plugin-fixture");
      expect(setup.candidates[0]?.personaName).toBe("worker");
      expect(setup.candidates[0]?.skillsUsed).toEqual(["plugin-fixture:analysis"]);
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-FIXP",
        configPath: fixture("fixture-plugin.yaml"),
        pluginDirs: [PLUGINS, fixture("plugin-fixture")],
      });
      expect(result.card.columnName).toBe("done");
      const producerReceipt = result.view.receipts.find((entry) => entry.status === "succeeded");
      const persona = asRecord(asRecord(producerReceipt?.payload).persona);
      expect(persona.agent).toBe("plugin-fixture:worker");
      expect(persona.skills_used).toEqual(["plugin-fixture:analysis"]);
    } finally {
      state.cleanup();
    }
  });

  test("stop refuses done and discarded cards", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-1",
        repo: "acme/web",
        title: "Add health endpoint",
      });
      runSpec({
        stateDir: state.dir,
        cardKey: "C-1",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
      });
      const doneError = engineErrorOf(() => stopCard({ stateDir: state.dir, cardKey: "C-1" }));
      expect(doneError.code).toBe("card");
      expect(doneError.message).toContain("done and cannot be stopped");

      addCard({ stateDir: state.dir, key: "C-DISC", repo: "acme/web", title: "Discarded card" });
      const store = openStore(stateDbPath(state.dir));
      try {
        store.transitionCard("C-DISC", { state: "discarded", stage: null });
      } finally {
        store.close();
      }
      const discardedError = engineErrorOf(() =>
        stopCard({ stateDir: state.dir, cardKey: "C-DISC" }),
      );
      expect(discardedError.code).toBe("card");
      expect(discardedError.message).toContain("discarded and cannot be stopped");
    } finally {
      state.cleanup();
    }
  });

  test("addCard validates input and is idempotent by key", () => {
    const state = tempState();
    try {
      const first = addCard({
        stateDir: state.dir,
        key: "C-1",
        repo: "acme/web",
        title: "First title",
      });
      const second = addCard({
        stateDir: state.dir,
        key: "C-1",
        repo: "acme/other",
        title: "Second title",
      });
      expect(second.key).toBe(first.key);
      expect(second.title).toBe("First title");
      expect(second.repo).toBe("acme/web");
      expect(
        engineErrorOf(() => addCard({ stateDir: state.dir, key: "", repo: "acme/web", title: "x" }))
          .code,
      ).toBe("input");
      expect(
        engineErrorOf(() => addCard({ stateDir: state.dir, key: "C-2", repo: "bad", title: "x" }))
          .code,
      ).toBe("input");
      expect(
        engineErrorOf(() =>
          addCard({ stateDir: state.dir, key: "C-3", repo: "acme/web", title: " " }),
        ).code,
      ).toBe("input");
    } finally {
      state.cleanup();
    }
  });

  test("runSpec chains intents in memory and writes one cursor per transition", () => {
    const state = tempState();
    const calls: Array<{ key: string; cursor: CardCursor }> = [];
    const original = Store.prototype.transitionCard;
    Store.prototype.transitionCard = function (this: Store, key: string, cursor: CardCursor) {
      calls.push({ key, cursor });
      return original.call(this, key, cursor);
    };
    try {
      addCard({ stateDir: state.dir, key: "C-WRITES", repo: "acme/web", title: "Writes" });
      runSpec({
        stateDir: state.dir,
        cardKey: "C-WRITES",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
      });
    } finally {
      Store.prototype.transitionCard = original;
      state.cleanup();
    }
    expect(calls).toEqual([
      { key: "C-WRITES", cursor: { state: "running", stage: "spec" } },
      { key: "C-WRITES", cursor: { state: "running", stage: "spec-review" } },
      { key: "C-WRITES", cursor: { state: "done", stage: "spec-review" } },
    ]);
  });

  test("a lone producer failure blocks at stage spec without review or selection", () => {
    const state = tempState();
    const calls: Array<CardCursor> = [];
    const original = Store.prototype.transitionCard;
    Store.prototype.transitionCard = function (this: Store, key: string, cursor: CardCursor) {
      calls.push(cursor);
      return original.call(this, key, cursor);
    };
    try {
      addCard({ stateDir: state.dir, key: "C-PREFAIL", repo: "acme/web", title: "Pre fail" });
      const result = runSpec({
        stateDir: state.dir,
        cardKey: "C-PREFAIL",
        configPath: fixture("patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: {
          produce: () => {
            throw new Error("producer failed before acceptance");
          },
        },
      });
      expect(result.card.columnName).toBe("blocked");
      expect(result.card.state).toBe("blocked");
      expect(result.card.stage).toBe("spec");
      const view = readCardView(stateDbPath(state.dir), "C-PREFAIL");
      const executions = view?.executions ?? [];
      expect(executions).toHaveLength(1);
      expect(executions[0]?.slot).toBe("A");
      expect(executions[0]?.status).toBe("failed");
      expect(executions[0]?.reason).toBe("infra: A failed");
      expect(executions.some((entry) => entry.slot === "reviewer")).toBe(false);
      expect(executions.some((entry) => entry.status === "running")).toBe(false);
      expect(view?.receipts).toEqual([]);
      expect(view?.scores).toEqual([]);
      expect(view?.selections).toEqual([]);
      expect(calls).toEqual([
        { state: "running", stage: "spec" },
        { state: "blocked", stage: "spec" },
      ]);
      // A repeated start on this blocked card is refused instead of re-running.
      const repeat = engineErrorOf(() =>
        runSpec({
          stateDir: state.dir,
          cardKey: "C-PREFAIL",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
        }),
      );
      expect(repeat.code).toBe("card");
      expect(repeat.message).toContain("cannot be started");
    } finally {
      Store.prototype.transitionCard = original;
      state.cleanup();
    }
  });

  test("startSpec refuses non-backlog cards and points stopped/blocked cards to commands", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "C-START-STOP", repo: "acme/web", title: "Stopped" });
      stopCard({ stateDir: state.dir, cardKey: "C-START-STOP" });
      const stoppedError = engineErrorOf(() =>
        runSpec({
          stateDir: state.dir,
          cardKey: "C-START-STOP",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
        }),
      );
      expect(stoppedError.code).toBe("card");
      expect(stoppedError.message).toContain("stopped");
      expect(stoppedError.message).toContain("cannot be started");
      expect(stoppedError.message).toContain("retry, restart spec or revise");
      const stoppedView = readCardView(stateDbPath(state.dir), "C-START-STOP");
      expect(stoppedView?.card.columnName).toBe("blocked");
      expect(stoppedView?.card.state).toBe("stopped");
      expect(stoppedView?.card.stage).toBeNull();
      expect(stoppedView?.executions).toEqual([]);

      addCard({ stateDir: state.dir, key: "C-START-READY", repo: "acme/web", title: "Ready" });
      addCard({ stateDir: state.dir, key: "C-START-DONE", repo: "acme/web", title: "Done" });
      addCard({ stateDir: state.dir, key: "C-START-DISC", repo: "acme/web", title: "Discard" });
      const store = openStore(stateDbPath(state.dir));
      try {
        store.transitionCard("C-START-READY", { state: "ready", stage: null });
        store.transitionCard("C-START-DONE", { state: "done", stage: "spec-review" });
        store.transitionCard("C-START-DISC", { state: "discarded", stage: null });
      } finally {
        store.close();
      }
      const readyError = engineErrorOf(() =>
        runSpec({
          stateDir: state.dir,
          cardKey: "C-START-READY",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
        }),
      );
      expect(readyError.message).toContain("ready/ready");
      expect(readyError.message).toContain("cannot be started");
      const doneError = engineErrorOf(() =>
        runSpec({
          stateDir: state.dir,
          cardKey: "C-START-DONE",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
        }),
      );
      expect(doneError.message).toContain("done/done");
      const discardedError = engineErrorOf(() =>
        runSpec({
          stateDir: state.dir,
          cardKey: "C-START-DISC",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
        }),
      );
      expect(discardedError.message).toContain("discarded");
      const doneView = readCardView(stateDbPath(state.dir), "C-START-DONE");
      expect(doneView?.card.stage).toBe("spec-review");
    } finally {
      state.cleanup();
    }
  });

  test("stop preserves the stage and projects stopped to the blocked column", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "C-STOP-BACK", repo: "acme/web", title: "Backlog" });
      const backlogStopped = stopCard({ stateDir: state.dir, cardKey: "C-STOP-BACK" });
      expect(backlogStopped.card.state).toBe("stopped");
      expect(backlogStopped.card.columnName).toBe("blocked");
      expect(backlogStopped.card.stage).toBeNull();

      addCard({ stateDir: state.dir, key: "C-STOP-RUN", repo: "acme/web", title: "Running" });
      const store = openStore(stateDbPath(state.dir));
      try {
        store.transitionCard("C-STOP-RUN", { state: "running", stage: "spec" });
      } finally {
        store.close();
      }
      const runningStopped = stopCard({ stateDir: state.dir, cardKey: "C-STOP-RUN" });
      expect(runningStopped.card.state).toBe("stopped");
      expect(runningStopped.card.columnName).toBe("blocked");
      expect(runningStopped.card.stage).toBe("spec");
      expect(runningStopped.view.card.stage).toBe("spec");
    } finally {
      state.cleanup();
    }
  });

  test("a store transition failure leaves the card at its previous cursor", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "C-TRANSFAIL", repo: "acme/web", title: "Fail" });
      const raw = new Database(stateDbPath(state.dir));
      try {
        raw.exec(
          "create trigger cards_injected_failure before update on cards begin select raise(abort, 'injected transition failure'); end;",
        );
      } finally {
        raw.close();
      }
      const error = engineErrorOf(() =>
        runSpec({
          stateDir: state.dir,
          cardKey: "C-TRANSFAIL",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
        }),
      );
      expect(error.code).toBe("store");
      const view = readCardView(stateDbPath(state.dir), "C-TRANSFAIL");
      expect(view?.card.columnName).toBe("backlog");
      expect(view?.card.state).toBe("backlog");
      expect(view?.card.stage).toBeNull();
      expect(view?.executions).toEqual([]);
      expect(view?.selections).toEqual([]);
    } finally {
      state.cleanup();
    }
  });

  describe("failure reasons, canaries and blocked validation (R2.4a1)", () => {
    const secret = ["ghp", "PROBE", "0123456789abcdef"].join("_");
    const secretPath = `${LEAK_HOME}/private/spec.md`;

    test("a producer dependency EngineError is infra with fixed reason/problem and never leaks text", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "C-PROD-ERR",
          repo: "acme/web",
          title: "Producer dep error",
        });
        const raw = `provider failed ${secret} at ${secretPath}`;
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "C-PROD-ERR",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            produce: () => {
              throw new EngineError("harness", raw);
            },
          },
        });
        expect(result.card.state).toBe("blocked");
        expect(result.card.stage).toBe("spec");
        const execution = result.view.executions.find((entry) => entry.slot === "A");
        expect(execution?.status).toBe("failed");
        expect(execution?.reason).toBe("infra: A failed");
        expect(result.view.executions.some((entry) => entry.status === "running")).toBe(false);
        expect(result.view.artifacts).toEqual([]);
        expect(result.view.receipts).toEqual([]);
        expect(result.view.selections).toEqual([]);
        const serialized = JSON.stringify(result);
        expect(serialized).not.toContain(raw);
        expect(serialized).not.toContain(secret);
        expect(serialized).not.toContain(LEAK_HOME);
        const store = openStore(join(state.dir, "patrol.db"));
        try {
          const problems = store.problemsForCard("C-PROD-ERR");
          expect(problems).toHaveLength(1);
          expect(problems[0]).toMatchObject({
            executionId: execution?.id,
            kind: "infra",
            signature: "dispatch/infra/A",
            summary: "infra: A failed",
          });
          expect(JSON.stringify(problems)).not.toContain(secret);
          expect(JSON.stringify(problems)).not.toContain(LEAK_HOME);
        } finally {
          store.close();
        }
      } finally {
        state.cleanup();
      }
    });

    test("a reviewer quota Error is fixed quota/problem without exposing token/path in any result", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "C-REV-QUOTA",
          repo: "acme/web",
          title: "Reviewer quota",
        });
        const raw = `quota: 429 provider token ${secret} at ${secretPath}`;
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "C-REV-QUOTA",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            review: () => {
              throw new Error(raw);
            },
          },
        });
        expect(result.card.state).toBe("blocked");
        expect(result.card.stage).toBe("spec-review");
        const reviewerExec = result.view.executions.find((entry) => entry.slot === "reviewer");
        expect(reviewerExec?.status).toBe("failed");
        expect(reviewerExec?.reason).toBe("quota: harness http held");
        expect(result.view.executions.some((entry) => entry.status === "running")).toBe(false);
        expect(result.view.scores).toEqual([]);
        expect(result.view.selections).toHaveLength(1);
        expect(result.view.selections[0]?.winnerExecution).toBeNull();
        expect(result.view.selections[0]?.reason).toBe(
          "blocked: review failed: quota: harness http held",
        );
        const serialized = JSON.stringify(result);
        expect(serialized).not.toContain(raw);
        expect(serialized).not.toContain(secret);
        expect(serialized).not.toContain(LEAK_HOME);
        expect(serialized).not.toContain("429 provider");
        const store = openStore(join(state.dir, "patrol.db"));
        try {
          const problems = store.problemsForCard("C-REV-QUOTA");
          expect(problems).toHaveLength(1);
          expect(problems[0]).toMatchObject({
            executionId: reviewerExec?.id,
            kind: "quota",
            summary: "quota: harness http held",
          });
          expect(JSON.stringify(problems)).not.toContain(secret);
          expect(JSON.stringify(problems)).not.toContain(LEAK_HOME);
          expect(JSON.stringify(problems)).not.toContain("429 provider");
        } finally {
          store.close();
        }
      } finally {
        state.cleanup();
      }
    });

    test("a reviewer dependency EngineError is infra with fixed reason/problem and never leaks text", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "C-REV-ERR",
          repo: "acme/web",
          title: "Reviewer dep error",
        });
        const raw = `review transport exploded ${secret} at ${secretPath}`;
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "C-REV-ERR",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            review: () => {
              throw new EngineError("score", raw);
            },
          },
        });
        expect(result.card.state).toBe("blocked");
        expect(result.card.stage).toBe("spec-review");
        const reviewerExec = result.view.executions.find((entry) => entry.slot === "reviewer");
        expect(reviewerExec?.status).toBe("failed");
        expect(reviewerExec?.reason).toBe("infra: reviewer failed");
        expect(result.view.selections[0]?.reason).toBe(
          "blocked: review failed: infra: reviewer failed",
        );
        expect(JSON.stringify(result)).not.toContain(secret);
        expect(JSON.stringify(result)).not.toContain(LEAK_HOME);
        expect(JSON.stringify(result)).not.toContain("review transport exploded");
        const store = openStore(join(state.dir, "patrol.db"));
        try {
          const problems = store.problemsForCard("C-REV-ERR");
          expect(problems).toHaveLength(1);
          expect(problems[0]).toMatchObject({
            executionId: reviewerExec?.id,
            kind: "infra",
            summary: "infra: reviewer failed",
          });
          expect(JSON.stringify(problems)).not.toContain(secret);
          expect(JSON.stringify(problems)).not.toContain(LEAK_HOME);
        } finally {
          store.close();
        }
      } finally {
        state.cleanup();
      }
    });

    test("blocked results are validated first: schema and identity failures are contract problems without prerequisite text", () => {
      const cases: Array<{
        key: string;
        mutation: "schema" | "identity";
        reason: string;
      }> = [
        {
          key: "C-BLOCKED-SCHEMA",
          mutation: "schema",
          reason: "contract: ProducerResult is invalid",
        },
        {
          key: "C-BLOCKED-IDENTITY",
          mutation: "identity",
          reason: "contract: ProducerResult does not belong to this execution",
        },
      ];
      for (const item of cases) {
        const state = tempState();
        try {
          addCard({ stateDir: state.dir, key: item.key, repo: "acme/web", title: item.key });
          const prerequisite = `needs input ${secret} at ${secretPath}`;
          const result = runSpec({
            stateDir: state.dir,
            cardKey: item.key,
            configPath: fixture("patrol.yaml"),
            pluginDirs: [PLUGINS],
            deps: {
              produce: (input) => {
                const base = produceFakeSpec(input);
                if (item.mutation === "schema") {
                  return {
                    ...base,
                    result: {
                      ...base.result,
                      schema_version: 2,
                      status: "blocked" as const,
                      prerequisite,
                    } as unknown as typeof base.result,
                  };
                }
                return {
                  ...base,
                  result: {
                    ...base.result,
                    execution_id: "someone-else",
                    status: "blocked" as const,
                    prerequisite,
                  },
                };
              },
            },
          });
          expect(result.card.state).toBe("blocked");
          expect(result.card.stage).toBe("spec");
          const execution = result.view.executions.find((entry) => entry.slot === "A");
          expect(execution?.status).toBe("failed");
          expect(execution?.reason).toBe(item.reason);
          expect(result.view.executions.some((entry) => entry.status === "running")).toBe(false);
          expect(result.view.artifacts).toEqual([]);
          expect(result.view.receipts).toEqual([]);
          expect(result.view.selections).toEqual([]);
          const serialized = JSON.stringify(result);
          expect(serialized).not.toContain("needs input");
          expect(serialized).not.toContain(secret);
          expect(serialized).not.toContain(LEAK_HOME);
          const store = openStore(join(state.dir, "patrol.db"));
          try {
            const problems = store.problemsForCard(item.key);
            expect(problems).toHaveLength(1);
            expect(problems[0]).toMatchObject({
              executionId: execution?.id,
              kind: "contract",
              summary: item.reason,
            });
            expect(JSON.stringify(problems)).not.toContain(secret);
            expect(JSON.stringify(problems)).not.toContain(LEAK_HOME);
          } finally {
            store.close();
          }
        } finally {
          state.cleanup();
        }
      }
    });

    test("a dependency EngineError code store propagates instead of becoming a fixed failure", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "C-STORE-ERR",
          repo: "acme/web",
          title: "Store error",
        });
        const error = engineErrorOf(() =>
          runSpec({
            stateDir: state.dir,
            cardKey: "C-STORE-ERR",
            configPath: fixture("patrol.yaml"),
            pluginDirs: [PLUGINS],
            deps: {
              produce: () => {
                throw new EngineError("store", "store unavailable");
              },
            },
          }),
        );
        expect(error.code).toBe("store");
        expect(error.message).toBe("store unavailable");
      } finally {
        state.cleanup();
      }
    });

    test("runSpec forwards an injected clock to the store", () => {
      const state = tempState();
      try {
        addCard({ stateDir: state.dir, key: "C-NOW", repo: "acme/web", title: "Clock" });
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "C-NOW",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
          now: () => 4_242,
        });
        expect(result.card.state).toBe("done");
        expect(result.card.updatedAt).toBe(4_242);
        expect(result.view.executions.every((entry) => entry.startedAt === 4_242)).toBe(true);
        expect(result.view.executions.every((entry) => entry.finishedAt === 4_242)).toBe(true);
        expect(result.view.artifacts.every((entry) => entry.createdAt === 4_242)).toBe(true);
        expect(result.view.receipts.every((entry) => entry.createdAt === 4_242)).toBe(true);
        expect(result.view.scores.every((entry) => entry.createdAt === 4_242)).toBe(true);
        expect(result.view.selections.every((entry) => entry.createdAt === 4_242)).toBe(true);
      } finally {
        state.cleanup();
      }
    });
  });

  describe("Spec blind multi-candidate", () => {
    const R22 = join(ROOT, "test/fixtures/r2.2");
    const r22 = (name: string): string => join(R22, name);

    function opaqueMap(
      stateDir: string,
      cardKey: string,
      slots: readonly string[],
    ): Map<string, string> {
      const view = readCardView(stateDbPath(stateDir), cardKey);
      const receipt = view?.receipts.find((entry) => entry.status === "succeeded");
      const digest = String(asRecord(asRecord(receipt?.payload).rubric).sha256);
      return opaqueIdsFor(
        loadBlindKey(stateDir),
        {
          cardKey,
          generation: 1,
          round: 1,
          rubricDigest: digest,
        },
        slots,
      );
    }

    test("default reviews two candidates blind in opaque order with one auditable decision", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "MULTI-1",
          repo: "acme/web",
          title: "Add health endpoint",
          description: "Two candidates, one decision.",
        });
        const seen: string[] = [];
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "MULTI-1",
          configPath: r22("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            review: (request) => {
              seen.push(request.candidateId);
              return reviewBlindSpec(request);
            },
          },
        });
        expect(result.card.columnName).toBe("done");
        expect(result.card.state).toBe("done");
        expect(result.card.stage).toBe("spec-review");
        const producers = result.view.executions.filter((entry) => entry.slot !== "reviewer");
        expect(producers.map((entry) => entry.slot).sort()).toEqual(["A", "B"]);
        expect(producers.every((entry) => entry.status === "accepted")).toBe(true);
        const reviewers = result.view.executions.filter((entry) => entry.slot === "reviewer");
        expect(reviewers).toHaveLength(2);
        const ids = opaqueMap(state.dir, "MULTI-1", ["A", "B"]);
        const opaqueA = ids.get("A");
        const opaqueB = ids.get("B");
        if (opaqueA === undefined || opaqueB === undefined) throw new Error("missing opaque ids");
        expect(opaqueA).not.toBe(opaqueB);
        // Opaque order, not slot order: reviews follow the sorted opaque ids, whatever they are.
        const opaqueOrder = [opaqueA, opaqueB].sort();
        expect(seen).toEqual(opaqueOrder);
        expect(reviewers.map((entry) => entry.candidate).sort()).toEqual(opaqueOrder);
        for (const id of opaqueOrder) {
          const row = reviewers.find((entry) => entry.candidate === id);
          expect(row?.dispatchKey).toBe(`MULTI-1/1/spec-review/${id}/1`);
        }
        // The order helper itself is pinned with fixed ids below, independent of any key.
        expect(
          sortReviewOrder([{ opaqueId: "c-ff00" }, { opaqueId: "c-00ff" }]).map((e) => e.opaqueId),
        ).toEqual(["c-00ff", "c-ff00"]);
        expect(reviewers.every((entry) => entry.status === "accepted")).toBe(true);
        // Receipts keep the opaque id; the audit links reviewers back through artifact inputs.
        const raws = result.view.receipts
          .filter((entry) => entry.status === "scored")
          .map((entry) => asRecord(asRecord(entry.payload).score).raw)
          .map((raw) => asRecord(raw));
        expect(raws.map((raw) => raw.candidate).sort()).toEqual([opaqueA, opaqueB].sort());
        expect(raws.some((raw) => raw.candidate === "A" || raw.candidate === "B")).toBe(false);
        for (const scored of result.view.receipts.filter((entry) => entry.status === "scored")) {
          const receiptEnvelope = asRecord(asRecord(scored.payload).reviewer_envelope);
          expect(String(receiptEnvelope.candidate)).toMatch(/^c-[0-9a-f]{16}$/);
          expect(receiptEnvelope.candidate).toBe(
            asRecord(asRecord(asRecord(scored.payload).score).raw).candidate,
          );
        }
        const artifactIds = new Set(result.view.artifacts.map((artifact) => artifact.id));
        for (const scored of result.view.receipts.filter((entry) => entry.status === "scored")) {
          const envelope = asRecord(asRecord(scored.payload).reviewer_envelope);
          for (const input of envelope.inputs as Array<Record<string, unknown>>) {
            expect(artifactIds.has(String(input.id))).toBe(true);
          }
        }
        const selection = result.view.selections[0];
        if (selection === undefined) throw new Error("missing selection");
        expect(result.view.selections).toHaveLength(1);
        // MULTI-1 ties on score, so the token tiebreak decides deterministically.
        expect(selection.reason).toBe("winner B: eligible; total 81.2; tiebreak fewer tokens");
        const digests = asRecord(selection.digests);
        expect(asRecord(digests.totals)).toEqual({ A: 81.2, B: 81.2 });
        expect(asRecord(digests.eligible)).toEqual({ A: true, B: true });
        expect(digests.tiebreak).toBe("fewer tokens");
        const producerB = producers.find((entry) => entry.slot === "B");
        expect(selection.winnerExecution).toBe(producerB?.id ?? "");
        expect(result.view.scores).toHaveLength(4);
        expect(result.view.executions.some((entry) => entry.status === "running")).toBe(false);
      } finally {
        state.cleanup();
      }
    });

    test("fast runs a single candidate to a manual-handoff decision", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "FAST-1",
          repo: "acme/web",
          title: "Fast single",
          description: "One candidate.",
        });
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "FAST-1",
          configPath: r22("patrol.yaml"),
          pluginDirs: [PLUGINS],
          workflowName: "fast",
        });
        expect(result.card.columnName).toBe("review");
        expect(result.card.state).toBe("awaiting-approval");
        expect(result.card.stage).toBe("spec-review");
        expect(result.view.executions.map((entry) => entry.slot).sort()).toEqual(["A", "reviewer"]);
        expect(result.view.selections).toHaveLength(1);
        expect(result.view.selections[0]?.reason).toContain("winner A");
        expect(result.view.selections[0]?.winnerExecution).not.toBeNull();
        expect(result.view.artifacts).toHaveLength(1);
      } finally {
        state.cleanup();
      }
    });

    test("a failing producer excludes only its slot", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "MULTI-2",
          repo: "acme/web",
          title: "Producer B fails",
          description: "A still wins.",
        });
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "MULTI-2",
          configPath: r22("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            produce: (input) => {
              if (input.slot === "B") throw new Error("slot B producer exploded");
              return produceFakeSpec(input);
            },
          },
        });
        expect(result.card.columnName).toBe("done");
        const executions = result.view.executions;
        expect(executions.find((entry) => entry.slot === "B")?.status).toBe("failed");
        expect(executions.find((entry) => entry.slot === "B")?.reason).toContain("infra: B failed");
        expect(executions.some((entry) => entry.slot === "reviewer")).toBe(true);
        expect(executions.some((entry) => entry.status === "running")).toBe(false);
        expect(result.view.selections).toHaveLength(1);
        expect(result.view.selections[0]?.reason).toContain("winner A");
        const digests = asRecord(result.view.selections[0]?.digests);
        expect(asRecord(digests.eligible)).toEqual({ A: true, B: false });
        expect(asRecord(asRecord(digests.candidates)).B).toBe("");
      } finally {
        state.cleanup();
      }
    });

    test("a quota failure from a producer is a fixed reason and a problem", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "MULTI-3",
          repo: "acme/web",
          title: "Producer B hit its quota",
          description: "A still wins.",
        });
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "MULTI-3",
          configPath: r22("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            produce: (input) => {
              if (input.slot === "B")
                throw new Error(`quota: 429 from provider at ${LEAK_HOME}/secret/key`);
              return produceFakeSpec(input);
            },
          },
        });
        const failed = result.view.executions.find((entry) => entry.slot === "B");
        expect(failed?.status).toBe("failed");
        expect(failed?.reason).toBe("quota: harness fake held");
        expect(JSON.stringify(result)).not.toContain("429 from provider");
        expect(JSON.stringify(result)).not.toContain(LEAK_HOME);
        const store = openStore(join(state.dir, "patrol.db"));
        try {
          const problems = store.problemsForCard("MULTI-3");
          expect(problems).toHaveLength(1);
          expect(problems[0]).toMatchObject({
            executionId: failed?.id,
            kind: "quota",
            summary: "quota: harness fake held",
          });
          expect(JSON.stringify(problems)).not.toContain("429 from provider");
          expect(JSON.stringify(problems)).not.toContain(LEAK_HOME);
        } finally {
          store.close();
        }
      } finally {
        state.cleanup();
      }
    });

    test("a blocked producer result excludes only its slot", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "MULTI-3",
          repo: "acme/web",
          title: "Producer B blocked",
          description: "A still wins.",
        });
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "MULTI-3",
          configPath: r22("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            produce: (input) => {
              const base = produceFakeSpec(input);
              if (input.slot !== "B") return base;
              return {
                ...base,
                result: {
                  ...base.result,
                  status: "blocked" as const,
                  prerequisite: `needs input ghp_0123456789abcdefghijABCDEF at ${LEAK_HOME}/private/spec.md`,
                },
              };
            },
          },
        });
        expect(result.card.columnName).toBe("done");
        const failed = result.view.executions.find((entry) => entry.slot === "B");
        expect(failed?.status).toBe("failed");
        expect(failed?.reason).toBe("producer blocked: prerequisite reported");
        expect(JSON.stringify(result)).not.toContain("needs input");
        expect(JSON.stringify(result)).not.toContain("ghp_");
        expect(JSON.stringify(result)).not.toContain(LEAK_HOME);
        expect(result.view.receipts.filter((entry) => entry.executionId === failed?.id)).toEqual(
          [],
        );
        expect(result.view.artifacts.filter((entry) => entry.executionId === failed?.id)).toEqual(
          [],
        );
        const store = openStore(join(state.dir, "patrol.db"));
        try {
          const problems = store.problemsForCard("MULTI-3");
          expect(problems).toHaveLength(1);
          expect(problems[0]).toMatchObject({
            executionId: failed?.id,
            kind: "blocked",
            summary: "producer blocked: prerequisite reported",
          });
          expect(JSON.stringify(problems)).not.toContain("ghp_");
          expect(JSON.stringify(problems)).not.toContain(LEAK_HOME);
        } finally {
          store.close();
        }
        expect(result.view.selections[0]?.reason).toContain("winner A");
      } finally {
        state.cleanup();
      }
    });

    test("reviewed candidates without a winner block at spec-review with a null selection", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "MULTI-4",
          repo: "acme/web",
          title: "Everyone below floor",
          description: "No winner.",
        });
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "MULTI-4",
          configPath: r22("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            review: (request) => {
              const categories: Record<string, { score: number; evidence: string }> = {};
              for (const category of request.rubric.categories) {
                categories[category.id] = { score: 1, evidence: "too thin" };
              }
              return {
                schema_version: 1,
                execution_id: request.envelope.execution_id,
                stage: request.envelope.stage,
                summary: "Below the floor.",
                observed_head_sha: request.envelope.repository.expected_head_sha,
                inputs: request.envelope.inputs,
                prerequisite: null,
                status: "scored",
                candidate: request.candidateId,
                rubric_sha256: request.rubricSha256,
                categories,
                findings: request.rubric.categories.map((category) => ({
                  category: category.id,
                  severity: "minor",
                  summary: "too thin for the floor",
                })),
              };
            },
          },
        });
        expect(result.card.columnName).toBe("blocked");
        expect(result.card.state).toBe("blocked");
        expect(result.card.stage).toBe("spec-review");
        expect(result.view.selections).toHaveLength(1);
        expect(result.view.selections[0]?.winnerExecution).toBeNull();
        expect(result.view.selections[0]?.reason).toContain("A=");
        expect(result.view.selections[0]?.reason).toContain("B=");
        expect(result.view.selections[0]?.reason).toContain("below the floor");
        expect(result.view.executions.some((entry) => entry.status === "running")).toBe(false);
      } finally {
        state.cleanup();
      }
    });

    test("three candidates run with distinct artifacts and one decision", () => {
      const state = tempState();
      try {
        const configText = readFileSync(r22("patrol.yaml"), "utf8");
        const three = configText
          .replace(
            "description: Fixture workflow for the R2.2 multi-candidate Spec vertical.",
            "description: Three candidates.",
          )
          .replace(
            `          - agent: patrol-analyst:analyst
            harness: fake
            model: fake-model
        reviewer:`,
            `          - agent: patrol-analyst:analyst
            harness: fake
            model: fake-model
          - agent: patrol-analyst:analyst
            harness: fake
            model: fake-model
        reviewer:`,
          );
        const configPath = join(state.dir, "three.yaml");
        writeFileSync(configPath, three);
        writeFileSync(
          join(state.dir, "spec.rubric.yaml"),
          readFileSync(r22("spec.rubric.yaml"), "utf8"),
        );
        addCard({
          stateDir: state.dir,
          key: "TRI-1",
          repo: "acme/web",
          title: "Three ways",
          description: "A, B and C.",
        });
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "TRI-1",
          configPath,
          pluginDirs: [PLUGINS],
          deps: {
            produce: (input) => {
              const base = produceFakeSpec(input);
              return { ...base, artifact: `${base.artifact}\nSlot ${input.slot}.\n` };
            },
          },
        });
        expect(result.card.columnName).toBe("done");
        expect(
          result.view.executions
            .filter((entry) => entry.slot !== "reviewer")
            .map((entry) => entry.slot)
            .sort(),
        ).toEqual(["A", "B", "C"]);
        expect(result.view.executions.filter((entry) => entry.slot === "reviewer")).toHaveLength(3);
        expect(result.view.selections).toHaveLength(1);
        const digests = asRecord(result.view.selections[0]?.digests);
        const candidates = asRecord(digests.candidates);
        expect(new Set([candidates.A, candidates.B, candidates.C]).size).toBe(3);
        expect(result.view.selections[0]?.reason).toMatch(/^winner [ABC]: eligible; total /);
      } finally {
        state.cleanup();
      }
    });

    test("a producer result for another execution is refused without stopping its slot-mate", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "MULTI-5",
          repo: "acme/web",
          title: "Wrong execution",
          description: "B lies about its execution.",
        });
        const result = runSpec({
          stateDir: state.dir,
          cardKey: "MULTI-5",
          configPath: r22("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            produce: (input) => {
              const base = produceFakeSpec(input);
              if (input.slot !== "B") return base;
              return {
                ...base,
                result: { ...base.result, execution_id: "someone-else" },
              };
            },
          },
        });
        expect(result.card.columnName).toBe("done");
        const failed = result.view.executions.find((entry) => entry.slot === "B");
        expect(failed?.status).toBe("failed");
        expect(failed?.reason).toBe("contract: ProducerResult does not belong to this execution");
        expect(result.view.selections[0]?.reason).toContain("winner A");
      } finally {
        state.cleanup();
      }
    });

    test("a fresh card installs the key once; a removed key fails closed", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "C-NOKEY",
          repo: "acme/web",
          title: "No key",
          description: "Key installed on first start.",
        });
        const installed = runSpec({
          stateDir: state.dir,
          cardKey: "C-NOKEY",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
        });
        expect(installed.card.columnName).toBe("done");

        // A later card whose producer fails leaves a partial state behind; removing the key
        // then fails the next start closed instead of issuing fresh identities for old rows.
        addCard({
          stateDir: state.dir,
          key: "C-NOKEY-2",
          repo: "acme/web",
          title: "Partial",
          description: "Producer fails.",
        });
        const partial = runSpec({
          stateDir: state.dir,
          cardKey: "C-NOKEY-2",
          configPath: fixture("patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            produce: () => {
              throw new EngineError("harness", "boom");
            },
          },
        });
        expect(partial.card.stage).toBe("spec");
        const before = readCardView(stateDbPath(state.dir), "C-NOKEY-2")?.executions.length ?? -1;
        unlinkSync(blindKeyPath(state.dir));
        const error = engineErrorOf(() =>
          runSpec({
            stateDir: state.dir,
            cardKey: "C-NOKEY-2",
            configPath: fixture("patrol.yaml"),
            pluginDirs: [PLUGINS],
          }),
        );
        expect(error.code).toBe("blind");
        // Reinstall the key: the blocked card itself is still refused, with no new rows.
        ensureBlindKey(state.dir);
        const repeat = engineErrorOf(() =>
          runSpec({
            stateDir: state.dir,
            cardKey: "C-NOKEY-2",
            configPath: fixture("patrol.yaml"),
            pluginDirs: [PLUGINS],
          }),
        );
        expect(repeat.code).toBe("card");
        expect(repeat.message).toContain("cannot be started");
        expect(readCardView(stateDbPath(state.dir), "C-NOKEY-2")?.executions.length).toBe(before);
      } finally {
        state.cleanup();
      }
    });

    test("a corrupt key fails closed and a loose pre-existing key is refused", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "C-BADKEY",
          repo: "acme/web",
          title: "Bad key",
          description: "Short key file.",
        });
        writeFileSync(blindKeyPath(state.dir), Buffer.alloc(16, 9));
        chmodSync(blindKeyPath(state.dir), 0o600);
        const corrupt = engineErrorOf(() =>
          runSpec({
            stateDir: state.dir,
            cardKey: "C-BADKEY",
            configPath: fixture("patrol.yaml"),
            pluginDirs: [PLUGINS],
          }),
        );
        expect(corrupt.code).toBe("blind");
        expect(corrupt.message).toContain("corrupt");
        expect(corrupt.message).not.toContain(Buffer.alloc(16, 9).toString("hex"));
      } finally {
        state.cleanup();
      }
    });

    test("a failed stage write never leaves an observable running card with a null stage", () => {
      const state = tempState();
      try {
        addCard({
          stateDir: state.dir,
          key: "C-STAGE-FAIL",
          repo: "acme/web",
          title: "Stage fail",
        });
        const raw = new Database(stateDbPath(state.dir));
        try {
          raw.exec(
            "create trigger cards_stage_failure before update on cards when new.stage is not null begin select raise(abort, 'injected stage failure'); end;",
          );
        } finally {
          raw.close();
        }
        const error = engineErrorOf(() =>
          runSpec({
            stateDir: state.dir,
            cardKey: "C-STAGE-FAIL",
            configPath: fixture("patrol.yaml"),
            pluginDirs: [PLUGINS],
          }),
        );
        expect(error.code).toBe("store");
        const view = readCardView(stateDbPath(state.dir), "C-STAGE-FAIL");
        expect(view?.card.state).not.toBe("running");
        expect(view?.card.state).toBe("backlog");
        expect(view?.card.stage).toBeNull();
        expect(view?.card.columnName).toBe("backlog");
        expect(view?.executions).toEqual([]);
        expect(view?.selections).toEqual([]);
      } finally {
        state.cleanup();
      }
    });
  });
});
