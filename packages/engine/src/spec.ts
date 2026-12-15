/** The R1.5 fake vertical: one card -> one fake Spec candidate -> blind fake review -> persisted decision. */

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { type Config, loadConfig, type WorkflowSpec } from "../../config/src/index.ts";
import {
  type TaskEnvelope,
  validateProducerResult,
  validateTaskEnvelope,
} from "../../contracts/src/index.ts";
import {
  type BlindArtifact,
  type BlindReviewRequest,
  type FakeProducerInput,
  type FakeProducerOutput,
  fakeIssueDigest,
  fakeIssueNumber,
  fakeRepositorySha,
  produceFakeSpec,
  reviewBlindSpec,
} from "../../harness/src/index.ts";
import { applyIntent, type CardCursor, type CardIntent } from "../../kernel/src/commands.ts";
import { type GateResult, runGates } from "../../kernel/src/gates.ts";
import { parseRubric, type Rubric, RubricError, rubricSha256 } from "../../kernel/src/rubrics.ts";
import {
  parseScoreResult,
  type ScoreExpectation,
  type ScoreResult,
  scoreWire,
} from "../../kernel/src/scoring.ts";
import { type Decision, select } from "../../kernel/src/selection.ts";
import {
  digestPersona,
  loadPlugins,
  type Persona,
  type Plugin,
  skillsUsed,
} from "../../plugins/src/index.ts";
import {
  type CardRow,
  type ExecutionRow,
  openStore,
  type SelectionRow,
  StoreError,
} from "../../store/src/index.ts";
import { EngineError } from "./errors.ts";
import { type CardView, readCardView, readReceiptForExecution, stateDbPath } from "./read.ts";

export interface ResolvedAgent {
  spec: AgentSpecLike;
  pluginName: string;
  personaName: string;
  persona: Persona;
  skillsUsed: string[];
  digest: string;
}

export interface ResolvedCandidate extends ResolvedAgent {
  slot: string;
}

type AgentSpecLike = WorkflowSpec["stages"]["Spec"]["reviewer"];

export interface SpecSetup {
  configPath: string;
  config: Config;
  workflow: WorkflowSpec;
  candidate: ResolvedCandidate;
  reviewer: ResolvedAgent;
  rubricPath: string;
  rubric: Rubric;
  rubricDigest: string;
}

export interface SpecHarnessDeps {
  produce: (input: FakeProducerInput) => FakeProducerOutput;
  review: (request: BlindReviewRequest) => unknown;
}

export interface RunSpecOptions {
  stateDir: string;
  cardKey: string;
  configPath: string;
  pluginDirs: readonly string[];
  workflowName?: string | null;
  deps?: Partial<SpecHarnessDeps>;
}

export interface RunSpecResult {
  card: CardRow;
  view: CardView;
  idempotent: boolean;
}

export interface LoadSpecSetupOptions {
  configPath: string;
  pluginDirs: readonly string[];
  workflowName?: string | null;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function splitAgentRef(ref: string): { pluginName: string; personaName: string } {
  const separator = ref.indexOf(":");
  if (separator <= 0 || separator === ref.length - 1) {
    throw new EngineError(
      "plugin",
      `agent reference ${JSON.stringify(ref)} must be <plugin>:<persona>`,
    );
  }
  return { pluginName: ref.slice(0, separator), personaName: ref.slice(separator + 1) };
}

function resolveAgent(
  spec: AgentSpecLike,
  plugins: readonly Plugin[],
  role: "candidate" | "reviewer",
): ResolvedAgent {
  const { pluginName, personaName } = splitAgentRef(spec.agent);
  const plugin = plugins.find((entry) => entry.manifest.name === pluginName);
  if (plugin === undefined) {
    throw new EngineError(
      "plugin",
      `${role} ${spec.agent}: plugin ${JSON.stringify(pluginName)} is not loaded`,
    );
  }
  const persona = plugin.personas.find((entry) => entry.name === personaName);
  if (persona === undefined) {
    throw new EngineError(
      "plugin",
      `${role} ${spec.agent}: persona ${JSON.stringify(personaName)} does not exist in plugin ${JSON.stringify(pluginName)}`,
    );
  }
  return {
    spec,
    pluginName,
    personaName,
    persona,
    skillsUsed: skillsUsed(plugin, personaName),
    digest: digestPersona(plugin, personaName),
  };
}

function rubricFileFor(configPath: string, rubricConfigPath: string): string {
  if (isAbsolute(rubricConfigPath)) {
    throw new EngineError(
      "rubric",
      `rubric path ${JSON.stringify(rubricConfigPath)} must be relative to the config file`,
    );
  }
  const configDir = dirname(resolve(configPath));
  const target = resolve(configDir, rubricConfigPath);
  const inside = relative(configDir, target);
  if (inside.startsWith("..") || isAbsolute(inside)) {
    throw new EngineError(
      "rubric",
      `rubric path ${JSON.stringify(rubricConfigPath)} escapes the config directory`,
    );
  }
  return target;
}

function loadSpecRubric(
  configPath: string,
  rubricConfigPath: string,
): { rubric: Rubric; rubricPath: string; digest: string } {
  const rubricPath = rubricFileFor(configPath, rubricConfigPath);
  let text: string;
  try {
    text = readFileSync(rubricPath, "utf8");
  } catch (error) {
    const code = error instanceof Error && "code" in error ? String(error.code) : "error";
    throw new EngineError(
      "rubric",
      `rubric ${JSON.stringify(rubricConfigPath)} could not be read (${code})`,
    );
  }
  let raw: unknown;
  try {
    raw = Bun.YAML.parse(text);
  } catch (error) {
    throw new EngineError(
      "rubric",
      `rubric ${JSON.stringify(rubricConfigPath)}: invalid YAML: ${messageOf(error)}`,
    );
  }
  let rubric: Rubric;
  try {
    rubric = parseRubric(raw);
  } catch (error) {
    if (error instanceof RubricError) {
      throw new EngineError(
        "rubric",
        `rubric ${JSON.stringify(rubricConfigPath)}: ${error.message}`,
      );
    }
    throw new EngineError(
      "rubric",
      `rubric ${JSON.stringify(rubricConfigPath)}: ${messageOf(error)}`,
    );
  }
  return { rubric, rubricPath, digest: rubricSha256(rubric) };
}

function discoverPluginRoots(pluginDirs: readonly string[]): string[] {
  const roots: string[] = [];
  for (const dir of pluginDirs) {
    if (!existsSync(dir)) {
      throw new EngineError("plugin", `plugins directory ${JSON.stringify(dir)} does not exist`);
    }
    if (existsSync(join(dir, "plugin.json"))) {
      roots.push(dir);
      continue;
    }
    let entries: Array<{ name: string; isDirectory(): boolean }>;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      throw new EngineError(
        "plugin",
        `plugins directory ${JSON.stringify(dir)}: ${messageOf(error)}`,
      );
    }
    const subdirectories = entries
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort()
      .filter((name) => existsSync(join(dir, name, "plugin.json")));
    if (subdirectories.length === 0) {
      throw new EngineError("plugin", `no plugins found in ${JSON.stringify(dir)}`);
    }
    for (const name of subdirectories) roots.push(join(dir, name));
  }
  return roots;
}

export function loadSpecSetup(options: LoadSpecSetupOptions): SpecSetup {
  let config: Config;
  try {
    config = loadConfig(options.configPath);
  } catch (error) {
    if (error instanceof Error && error.name === "ConfigError") {
      throw new EngineError("config", error.message);
    }
    throw new EngineError("config", `config could not be loaded: ${messageOf(error)}`);
  }
  let workflow: WorkflowSpec;
  try {
    workflow = config.workflowOf(options.workflowName);
  } catch (error) {
    if (error instanceof Error && error.name === "ConfigError") {
      throw new EngineError("config", error.message);
    }
    throw new EngineError("config", `workflow could not be loaded: ${messageOf(error)}`);
  }
  if (workflow.enabledThrough !== "Spec") {
    throw new EngineError(
      "phase",
      `workflow ${JSON.stringify(workflow.name)} enables through ${workflow.enabledThrough}; this build runs only enabled_through: Spec (Plan and Build are not implemented yet)`,
    );
  }
  const stage = workflow.stages.Spec;
  if (stage.candidates.length !== 1) {
    throw new EngineError(
      "workflow",
      `workflow ${JSON.stringify(workflow.name)} stage Spec must define exactly one candidate; found ${stage.candidates.length}`,
    );
  }
  const candidateSpec = stage.candidates[0];
  if (candidateSpec === undefined) {
    throw new EngineError(
      "workflow",
      `workflow ${JSON.stringify(workflow.name)} has no Spec candidate`,
    );
  }

  let plugins: Plugin[];
  try {
    plugins = loadPlugins(discoverPluginRoots(options.pluginDirs));
  } catch (error) {
    if (error instanceof EngineError) throw error;
    throw new EngineError("plugin", messageOf(error));
  }
  const candidate = resolveAgent(candidateSpec, plugins, "candidate");
  const reviewer = resolveAgent(stage.reviewer, plugins, "reviewer");
  if (candidateSpec.harness !== "fake") {
    throw new EngineError(
      "harness",
      `candidate harness ${JSON.stringify(candidateSpec.harness)} is not available; this phase runs the deterministic fake harness "fake"`,
    );
  }
  if (stage.reviewer.harness !== "http") {
    throw new EngineError(
      "harness",
      `reviewer harness ${JSON.stringify(stage.reviewer.harness)} is not available; this phase runs the deterministic in-process reviewer "http"`,
    );
  }

  const loadedRubric = loadSpecRubric(options.configPath, stage.rubric);
  return {
    configPath: options.configPath,
    config,
    workflow,
    candidate: { ...candidate, slot: candidateSpec.slot },
    reviewer,
    rubricPath: loadedRubric.rubricPath,
    rubric: loadedRubric.rubric,
    rubricDigest: loadedRubric.digest,
  };
}

export function buildBlindReviewRequest(input: {
  candidateId: string;
  artifact: BlindArtifact;
  rubric: Rubric;
  rubricSha256: string;
  envelope: TaskEnvelope;
}): BlindReviewRequest {
  return {
    candidateId: input.candidateId,
    artifact: {
      kind: input.artifact.kind,
      digest: input.artifact.digest,
      text: input.artifact.text,
    },
    rubric: input.rubric,
    rubricSha256: input.rubricSha256,
    envelope: input.envelope,
  };
}

export function validateSpecScore(input: {
  rubric: Rubric;
  rubricDigest: string;
  rawScore: unknown;
  expected: ScoreExpectation;
}): ScoreResult {
  try {
    return parseScoreResult(input.rubric, input.rubricDigest, input.rawScore, input.expected);
  } catch (error) {
    throw new EngineError("score", messageOf(error));
  }
}

export function decideSpec(input: {
  rubric: Rubric;
  candidateId: string;
  artifact: { digest: string; size: number };
  gates: readonly GateResult[];
  score: ScoreResult;
  tokens: number;
  latencySeconds: number;
}): Decision {
  try {
    return select(input.rubric, [
      {
        slot: input.candidateId,
        digest: input.artifact.digest,
        gates: input.gates,
        score: input.score,
        reviewFailed: null,
        tokens: input.tokens,
        latencySeconds: input.latencySeconds,
        size: input.artifact.size,
      },
    ]);
  } catch (error) {
    throw new EngineError("selection", messageOf(error));
  }
}

function storedRubricDigest(dbPath: string, executionId: string): string {
  const receipt = readReceiptForExecution(dbPath, executionId);
  if (receipt === null) {
    throw new EngineError("state", "producer receipt was not persisted");
  }
  const payload = receipt.payload;
  if (
    payload === null ||
    typeof payload !== "object" ||
    Array.isArray(payload) ||
    !("rubric_sha256" in payload) ||
    typeof payload.rubric_sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(payload.rubric_sha256)
  ) {
    throw new EngineError("state", "producer receipt does not record rubric_sha256");
  }
  return payload.rubric_sha256;
}

function specDispatchKey(
  card: CardRow,
  stage: "spec" | "spec-review",
  candidateId: string,
): string {
  return `${card.key}/${card.generation}/${stage}/${candidateId}/1`;
}

function decisionReason(decision: Decision, candidateId: string): string {
  if (decision.winner !== null) {
    const total = decision.totals[decision.winner] ?? 0;
    const tiebreak = decision.tiebreak === null ? "" : `; tiebreak ${decision.tiebreak}`;
    return `winner ${decision.winner}: eligible; total ${total}${tiebreak}`;
  }
  const why = decision.reasons[candidateId] ?? "no eligible candidate";
  return why.startsWith("review blocked:") ? why : `blocked: ${why}`;
}

function cursorOf(card: CardRow): CardCursor {
  return { state: card.state, stage: card.stage };
}

function advanceCursor(cursor: CardCursor, intent: CardIntent): CardCursor {
  const result = applyIntent(intent, cursor);
  if (!result.ok) throw new EngineError("card", result.reason);
  return result.to;
}

function transitionCard(
  store: ReturnType<typeof openStore>,
  key: string,
  cursor: CardCursor,
): CardRow {
  return wrapStore(() => store.transitionCard(key, cursor));
}

function wrapStore<T>(action: () => T): T {
  try {
    return action();
  } catch (error) {
    if (error instanceof EngineError) throw error;
    if (error instanceof StoreError) throw new EngineError("store", error.message);
    throw new EngineError("store", messageOf(error));
  }
}

function startExecution(
  store: ReturnType<typeof openStore>,
  input: Parameters<ReturnType<typeof openStore>["startExecution"]>[0],
): ExecutionRow {
  return wrapStore(() => store.startExecution(input));
}

function finishExecution(
  store: ReturnType<typeof openStore>,
  id: string,
  status: Parameters<ReturnType<typeof openStore>["finishExecution"]>[1],
  reason: string,
): void {
  wrapStore(() => store.finishExecution(id, status, reason));
}

export function runSpec(options: RunSpecOptions): RunSpecResult {
  const dbPath = stateDbPath(options.stateDir);
  const store = openStore(dbPath);
  const deps: SpecHarnessDeps = {
    produce: options.deps?.produce ?? produceFakeSpec,
    review: options.deps?.review ?? reviewBlindSpec,
  };
  try {
    return runSpecWithStore({ dbPath, store, options, deps });
  } finally {
    store.close();
  }
}

function runSpecWithStore(input: {
  dbPath: string;
  store: ReturnType<typeof openStore>;
  options: RunSpecOptions;
  deps: SpecHarnessDeps;
}): RunSpecResult {
  const { dbPath, store, options, deps } = input;
  const card = store.getCard(options.cardKey);
  if (card === null) {
    throw new EngineError("card", `card ${options.cardKey} is not on the board`);
  }
  if (card.state === "discarded") {
    throw new EngineError("card", `card ${card.key} is discarded and cannot be started`);
  }
  if (card.state === "stopped") {
    throw new EngineError(
      "card",
      `card ${card.key} is stopped and cannot be started (resuming a stopped card is R2.3)`,
    );
  }
  const existingView = readCardView(dbPath, card.key);
  const existingSelection = existingView?.selections.find((selection) => selection.round === 1);
  if (existingSelection !== undefined) {
    const current = store.getCard(card.key) ?? card;
    if (existingView === null) {
      throw new EngineError("state", `card ${card.key} has a selection but cannot be read back`);
    }
    return { card: current, view: existingView, idempotent: true };
  }
  if (card.state !== "backlog" || card.columnName !== "backlog") {
    throw new EngineError(
      "card",
      `card ${card.key} is in ${card.columnName}/${card.state} and cannot be started`,
    );
  }

  const workflowName = options.workflowName ?? card.workflow;
  const setup = loadSpecSetup({
    configPath: options.configPath,
    pluginDirs: options.pluginDirs,
    workflowName,
  });
  const startCursor = advanceCursor(advanceCursor(cursorOf(card), { kind: "start", arg: null }), {
    kind: "enter-stage",
    stage: "spec",
  });
  let currentCard = card;
  if (setup.workflow.name !== card.workflow) {
    currentCard = wrapStore(() =>
      store.putCard({
        key: card.key,
        repo: card.repo,
        title: card.title,
        description: card.description,
        workflow: setup.workflow.name,
      }),
    );
  }

  const slot = setup.candidate.slot;
  const headSha = fakeRepositorySha(currentCard.repo, currentCard.key);
  const candidateExec = startExecution(store, {
    cardKey: currentCard.key,
    dispatchKey: specDispatchKey(currentCard, "spec", slot),
    slot,
    candidate: setup.candidate.personaName,
    attempt: 1,
    round: 1,
  });
  let producerAccepted = false;
  try {
    transitionCard(store, currentCard.key, startCursor);

    const envelope: TaskEnvelope = {
      schema_version: 1,
      execution_id: candidateExec.id,
      card_id: currentCard.key,
      generation: currentCard.generation,
      stage: "spec",
      attempt: 1,
      candidate: slot as TaskEnvelope["candidate"],
      issue: {
        number: fakeIssueNumber(currentCard.key),
        snapshot_sha256: fakeIssueDigest(currentCard.key),
      },
      repository: {
        base_sha: headSha,
        expected_head_sha: headSha,
      },
      profile: { name: setup.candidate.spec.agent, sha256: setup.candidate.digest },
      inputs: [],
      feedback: [],
      limits: { deadline_seconds: setup.config.runtime.standardTimeoutSeconds },
    };
    const envelopeErrors = validateTaskEnvelope(envelope);
    if (envelopeErrors.length > 0) {
      throw new EngineError("contract", `TaskEnvelope is invalid: ${envelopeErrors.join("; ")}`);
    }

    const produced = deps.produce({
      key: currentCard.key,
      repo: currentCard.repo,
      title: currentCard.title,
      slot,
      executionId: candidateExec.id,
      skillsUsed: setup.candidate.skillsUsed,
    });
    const resultErrors = validateProducerResult(produced.result);
    if (resultErrors.length > 0) {
      throw new EngineError("contract", `ProducerResult is invalid: ${resultErrors.join("; ")}`);
    }
    if (produced.result.execution_id !== candidateExec.id || produced.result.stage !== "spec") {
      throw new EngineError("contract", "ProducerResult does not belong to this spec execution");
    }
    const contractValid =
      envelopeErrors.length === 0 &&
      resultErrors.length === 0 &&
      produced.result.execution_id === candidateExec.id &&
      produced.result.stage === "spec";

    const artifactData = new TextEncoder().encode(produced.artifact);
    const artifact = wrapStore(() =>
      store.putArtifact({
        cardKey: currentCard.key,
        executionId: candidateExec.id,
        kind: produced.artifactKind,
        data: artifactData,
      }),
    );
    const producerPayload = {
      kind: "producer",
      artifact: {
        id: artifact.id,
        kind: artifact.kind,
        sha256: artifact.sha256,
        size: artifact.size,
      },
      producer_result: produced.result,
      task_envelope: envelope,
      rubric: { path: setup.workflow.stages.Spec.rubric, sha256: setup.rubricDigest },
      rubric_sha256: setup.rubricDigest,
      persona: {
        agent: setup.candidate.spec.agent,
        digest: setup.candidate.digest,
        skills_used: setup.candidate.skillsUsed,
      },
      persona_digest: setup.candidate.digest,
      skills_used: setup.candidate.skillsUsed,
      harness: setup.candidate.spec.harness,
      tokens: produced.tokens,
      latency_seconds: produced.latencySeconds,
    };
    wrapStore(() =>
      store.putReceipt({
        executionId: candidateExec.id,
        cardKey: currentCard.key,
        status: "succeeded",
        payload: producerPayload,
      }),
    );
    finishExecution(store, candidateExec.id, "accepted", "succeeded");
    producerAccepted = true;

    const reviewCursor = advanceCursor(startCursor, {
      kind: "enter-stage",
      stage: "spec-review",
    });
    // The digest used to validate the reviewer's score is read back from the persisted producer receipt.
    const rubricDigest = storedRubricDigest(dbPath, candidateExec.id);
    const reviewerExec = startExecution(store, {
      cardKey: currentCard.key,
      dispatchKey: specDispatchKey(currentCard, "spec-review", slot),
      slot: "reviewer",
      candidate: setup.reviewer.personaName,
      attempt: 1,
      round: 1,
    });
    try {
      transitionCard(store, currentCard.key, reviewCursor);
      const reviewerEnvelope: TaskEnvelope = {
        schema_version: 1,
        execution_id: reviewerExec.id,
        card_id: currentCard.key,
        generation: currentCard.generation,
        stage: "spec-review",
        attempt: 1,
        candidate: slot as TaskEnvelope["candidate"],
        issue: {
          number: fakeIssueNumber(currentCard.key),
          snapshot_sha256: fakeIssueDigest(currentCard.key),
        },
        repository: { base_sha: headSha, expected_head_sha: headSha },
        profile: { name: setup.reviewer.spec.agent, sha256: setup.reviewer.digest },
        inputs: [{ kind: "spec", id: artifact.id, sha256: artifact.sha256 }],
        feedback: [],
        limits: { deadline_seconds: setup.config.runtime.standardTimeoutSeconds },
      };
      const reviewerEnvelopeErrors = validateTaskEnvelope(reviewerEnvelope);
      if (reviewerEnvelopeErrors.length > 0) {
        throw new EngineError(
          "contract",
          `reviewer TaskEnvelope is invalid: ${reviewerEnvelopeErrors.join("; ")}`,
        );
      }
      const blind = buildBlindReviewRequest({
        candidateId: slot,
        artifact: { kind: produced.artifactKind, digest: artifact.sha256, text: produced.artifact },
        rubric: setup.rubric,
        rubricSha256: rubricDigest,
        envelope: reviewerEnvelope,
      });
      let rawScore: unknown;
      try {
        rawScore = deps.review(blind);
      } catch (error) {
        if (error instanceof EngineError) throw error;
        throw new EngineError("score", messageOf(error));
      }
      const expected: ScoreExpectation = {
        expectedCandidate: slot,
        expectedExecutionId: reviewerEnvelope.execution_id,
        expectedStage: "spec-review",
        expectedInputs: reviewerEnvelope.inputs,
        expectedHeadSha: reviewerEnvelope.repository.expected_head_sha,
      };
      const score = validateSpecScore({
        rubric: setup.rubric,
        rubricDigest,
        rawScore,
        expected,
      });
      const gates = runGates(setup.rubric, { text: produced.artifact, contractValid });
      const decision = decideSpec({
        rubric: setup.rubric,
        candidateId: slot,
        artifact: { digest: artifact.sha256, size: artifact.size },
        gates,
        score,
        tokens: produced.tokens,
        latencySeconds: produced.latencySeconds,
      });
      const reviewerPayload = {
        kind: "reviewer",
        blind: {
          candidate_id: slot,
          artifact_sha256: artifact.sha256,
          rubric_sha256: rubricDigest,
        },
        rubric_sha256: rubricDigest,
        reviewer_envelope: reviewerEnvelope,
        score: {
          raw: rawScore,
          normalized: scoreWire(score),
        },
        gates,
        decision,
        persona: {
          agent: setup.reviewer.spec.agent,
          digest: setup.reviewer.digest,
          skills_used: setup.reviewer.skillsUsed,
        },
        persona_digest: setup.reviewer.digest,
        skills_used: setup.reviewer.skillsUsed,
        harness: setup.reviewer.spec.harness,
      };
      wrapStore(() =>
        store.putReceipt({
          executionId: reviewerExec.id,
          cardKey: currentCard.key,
          status: score.status,
          payload: reviewerPayload,
        }),
      );
      if (score.status === "scored") {
        for (const category of setup.rubric.categories) {
          const categoryScore = score.categories[category.id];
          if (categoryScore === undefined) {
            throw new EngineError("score", `score has no entry for category ${category.id}`);
          }
          wrapStore(() =>
            store.putScore({
              executionId: reviewerExec.id,
              category: category.id,
              score: categoryScore.score,
              evidence: categoryScore.evidence,
            }),
          );
        }
      }
      const winnerExecution = decision.winner === null ? null : candidateExec.id;
      const selection: Pick<SelectionRow, "cardKey" | "round" | "winnerExecution" | "reason"> = {
        cardKey: currentCard.key,
        round: 1,
        winnerExecution,
        reason: decisionReason(decision, slot),
      };
      wrapStore(() =>
        store.recordSelection({
          ...selection,
          digests: {
            artifact: artifact.sha256,
            rubric: rubricDigest,
            candidates: decision.digests,
          },
        }),
      );
      const reviewerReason =
        decision.winner !== null
          ? "winner"
          : score.status === "blocked"
            ? `review blocked: ${score.prerequisite}`
            : "blocked";
      finishExecution(store, reviewerExec.id, "accepted", reviewerReason);
      const finalCursor = advanceCursor(reviewCursor, {
        kind: "finish-stage",
        outcome: decision.winner === null ? "blocked" : "done",
      });
      transitionCard(store, currentCard.key, finalCursor);
    } catch (error) {
      try {
        finishExecution(store, reviewerExec.id, "failed", "review failed");
      } catch {
        // Preserve the original failure.
      }
      throw error;
    }

    const view = readCardView(dbPath, currentCard.key);
    const finalCard = store.getCard(currentCard.key);
    if (view === null || finalCard === null) {
      throw new EngineError("state", `card ${currentCard.key} disappeared after the decision`);
    }
    return { card: finalCard, view, idempotent: false };
  } catch (error) {
    if (!producerAccepted) {
      try {
        finishExecution(store, candidateExec.id, "failed", messageOf(error));
      } catch {
        // Preserve the original failure.
      }
    }
    try {
      const current = store.getCard(currentCard.key);
      if (current !== null && current.state === "running") {
        const finished = applyIntent(
          { kind: "finish-stage", outcome: "blocked" },
          cursorOf(current),
        );
        if (finished.ok) transitionCard(store, currentCard.key, finished.to);
      }
    } catch {
      // Preserve the original failure.
    }
    throw error;
  }
}
