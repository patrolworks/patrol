import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  validateProducerResult,
  validateTaskEnvelope,
} from "../../packages/contracts/src/index.ts";
import {
  addCard,
  decideSpec,
  EngineError,
  loadSpecSetup,
  readCardView,
  runSpec,
  stateDbPath,
  stopCard,
  validateSpecScore,
} from "../../packages/engine/src/index.ts";
import { parseRubric, type Rubric, rubricSha256 } from "../../packages/kernel/src/rubrics.ts";
import { parseScoreResult, SCORE_SCHEMA } from "../../packages/kernel/src/scoring.ts";
import { openStore } from "../../packages/store/src/index.ts";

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

function validRawScore(
  rubric: Rubric,
  digest: string,
  candidateId: string,
): Record<string, unknown> {
  const categories: Record<string, { score: number; evidence: string }> = {};
  for (const category of rubric.categories) {
    categories[category.id] = { score: 4, evidence: "checked the artifact" };
  }
  return {
    schema: SCORE_SCHEMA,
    candidate: candidateId,
    rubric_sha256: digest,
    categories,
    findings: [],
  };
}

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
      expect(reviewer?.dispatchKey).toBe("C-1/1/spec-review/A/1");
      expect(reviewer?.status).toBe("accepted");
      expect(reviewer?.reason).toBe("winner");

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
      expect(persona.agent).toBe("patrol-workflow:analyst");
      expect(persona.digest).toBe(asRecord(asRecord(producerPayload.task_envelope).profile).sha256);
      expect(persona.skills_used).toEqual([
        "patrol-workflow:repository-conventions",
        "patrol-workflow:specification",
      ]);

      const reviewerPayload = asRecord(reviewerReceipt.payload);
      const blind = asRecord(reviewerPayload.blind);
      expect(blind.candidate_id).toBe("A");
      expect(blind.artifact_sha256).toBe(artifact.sha256);
      expect(blind.rubric_sha256).toBe(rubricDigest);
      const storedScore = asRecord(reviewerPayload.score);
      expect(storedScore.schema).toBe("patrol.score.v1");
      expect(storedScore.candidate).toBe("A");
      expect(storedScore.rubric_sha256).toBe(rubricDigest);
      const decision = asRecord(reviewerPayload.decision);
      expect(decision.winner).toBe("A");
      expect(asRecord(decision.digests).A).toBe(artifact.sha256);
      const reviewerPersona = asRecord(reviewerPayload.persona);
      expect(reviewerPersona.agent).toBe("patrol-workflow:spec-reviewer");
      expect(reviewerPersona.skills_used).toEqual([
        "patrol-workflow:repository-conventions",
        "patrol-workflow:spec-review",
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
      expect(selection.reason).toContain("winner A");
      const digests = asRecord(selection.digests);
      expect(digests.artifact).toBe(artifact.sha256);
      expect(digests.rubric).toBe(rubricDigest);
      expect(asRecord(digests.candidates).A).toBe(artifact.sha256);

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
      expect(asRecord(reviewerPayload.decision).winner).toBe("A");
    } finally {
      state.cleanup();
    }
  });

  test("the score uses the rubric digest supplied by the receipt, never a recomputed one", () => {
    const rubric = fixtureRubric();
    const realDigest = rubricSha256(rubric);
    const storedDigest = "0".repeat(64);
    expect(realDigest).not.toBe(storedDigest);
    const raw = validRawScore(rubric, storedDigest, "A");
    const score = validateSpecScore({
      rubric,
      rubricDigest: storedDigest,
      candidateId: "A",
      rawScore: raw,
    });
    expect(score.rubricSha256).toBe(storedDigest);
    expect(parseScoreResult(rubric, storedDigest, raw, "A").rubricSha256).toBe(storedDigest);
  });

  test("invalid ScoreResult is refused before any decision is recorded", () => {
    const state = tempState();
    try {
      addCard({
        stateDir: state.dir,
        key: "C-BAD-SCORE",
        repo: "acme/web",
        title: "Bad score test",
      });
      const error = engineErrorOf(() => {
        runSpec({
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
                schema: SCORE_SCHEMA,
                candidate: request.candidateId,
                rubric_sha256: request.rubricSha256,
                categories,
                findings: [],
              };
            },
          },
        });
      });
      expect(error.code).toBe("score");
      const view = readCardView(stateDbPath(state.dir), "C-BAD-SCORE");
      expect(view).not.toBeNull();
      expect(view?.selections).toEqual([]);
      expect(view?.scores).toEqual([]);
      expect(view?.card.columnName).not.toBe("done");
      expect(view?.card.state).not.toBe("done");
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
      candidateId: "A",
      rawScore: validRawScore(rubric, digest, "A"),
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
        expect(view?.card.state).toBe("idle");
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
      expect(setup.candidate.pluginName).toBe("plugin-fixture");
      expect(setup.candidate.personaName).toBe("worker");
      expect(setup.candidate.skillsUsed).toEqual(["plugin-fixture:analysis"]);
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
        store.moveCard("C-DISC", "discarded", "discarded");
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
});
