/**
 * The fake Spec vertical: one card -> one to three fake Spec candidates -> blind fake reviews
 * in opaque order -> one persisted decision. Producer slots (A/B/C) never reach the reviewer:
 * reviews see only opaque candidate ids derived from the installation-local blind key.
 */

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
import { type CandidateEvidence, type Decision, select } from "../../kernel/src/selection.ts";
import {
  digestPersona,
  loadPlugins,
  type Persona,
  type Plugin,
  skillsUsed,
} from "../../plugins/src/index.ts";
import {
  type ArtifactRow,
  type CardRow,
  type ExecutionRow,
  openStore,
  type SelectionRow,
  StoreError,
} from "../../store/src/index.ts";
import { ensureBlindKey, loadBlindKey, opaqueIdsFor } from "./blind.ts";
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
  candidates: ResolvedCandidate[];
  reviewer: ResolvedAgent;
  rubricPath: string;
  rubric: Rubric;
  rubricDigest: string;
}

export interface SpecHarnessDeps {
  produce: (input: FakeProducerInput) => FakeProducerOutput;
  review: (request: BlindReviewRequest) => unknown;
}

export const SPEC_CHECKPOINTS = [
  "round-start",
  "producer-start",
  "producer-before-dispatch",
  "producer-before-artifact",
  "producer-artifact",
  "producer-before-receipt",
  "producer-receipt",
  "producer-before-accept",
  "producer-accepted",
  "reviewer-stage",
  "reviewer-before-start",
  "reviewer-start",
  "before-review",
  "after-review",
  "reviewer-before-receipt",
  "reviewer-receipt",
  "reviewer-scores",
  "reviewer-before-accept",
  "reviewer-accepted",
  "before-selection",
  "after-selection",
  "before-transition",
  "after-transition",
] as const;
export type SpecCheckpoint = (typeof SPEC_CHECKPOINTS)[number];
export type SpecCheckpointHook = (checkpoint: SpecCheckpoint) => void;

/** Test seam: abort the current call without any cleanup, as a killed process would leave the store. */
export class SimulatedCrash extends Error {
  readonly point: string;

  constructor(point: string) {
    super(`simulated crash at ${point}`);
    this.name = "SimulatedCrash";
    this.point = point;
  }
}

export interface RunSpecOptions {
  stateDir: string;
  cardKey: string;
  configPath: string;
  pluginDirs: readonly string[];
  workflowName?: string | null;
  deps?: Partial<SpecHarnessDeps>;
  checkpoint?: SpecCheckpointHook;
  /** Clock for the store and the reason/problem timestamps; tests pin it, production leaves the default. */
  now?: () => number;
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
  if (stage.candidates.length < 1 || stage.candidates.length > 3) {
    throw new EngineError(
      "workflow",
      `workflow ${JSON.stringify(workflow.name)} stage Spec must define one to three candidates; found ${stage.candidates.length}`,
    );
  }
  const seenSlots = new Set<string>();
  for (const candidateSpec of stage.candidates) {
    if (!/^[ABC]$/.test(candidateSpec.slot)) {
      throw new EngineError(
        "workflow",
        `workflow ${JSON.stringify(workflow.name)} has a Spec candidate outside slots A/B/C: ${JSON.stringify(candidateSpec.slot)}`,
      );
    }
    if (seenSlots.has(candidateSpec.slot)) {
      throw new EngineError(
        "workflow",
        `workflow ${JSON.stringify(workflow.name)} repeats Spec slot ${JSON.stringify(candidateSpec.slot)}`,
      );
    }
    seenSlots.add(candidateSpec.slot);
    if (candidateSpec.harness !== "fake") {
      throw new EngineError(
        "harness",
        `candidate harness ${JSON.stringify(candidateSpec.harness)} is not available; this phase runs the deterministic fake harness "fake"`,
      );
    }
  }

  let plugins: Plugin[];
  try {
    plugins = loadPlugins(discoverPluginRoots(options.pluginDirs));
  } catch (error) {
    if (error instanceof EngineError) throw error;
    throw new EngineError("plugin", messageOf(error));
  }
  const candidates = stage.candidates.map((candidateSpec) => ({
    ...resolveAgent(candidateSpec, plugins, "candidate"),
    slot: candidateSpec.slot,
  }));
  const reviewer = resolveAgent(stage.reviewer, plugins, "reviewer");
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
    candidates,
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
  round: number,
  attempt = 1,
): string {
  // Round 1 attempt 1 keeps the original `.../<attempt>` identity for replay compatibility; every later
  // round or attempt carries both numbers, so rounds can never collide with old rows.
  const suffix = round === 1 && attempt === 1 ? "1" : `${round}.${attempt}`;
  return `${card.key}/${card.generation}/${stage}/${candidateId}/${suffix}`;
}

export function latestRound(view: CardView | null): number {
  if (view === null) return 0;
  let round = 0;
  for (const execution of view.executions) if (execution.round > round) round = execution.round;
  for (const selection of view.selections) if (selection.round > round) round = selection.round;
  return round;
}

/**
 * Blind review order: by opaque candidate id, never by slot. The ids are keyed hashes, so this
 * order is uncorrelated with A/B/C; tests pin it with fixed ids.
 */
export function sortReviewOrder<T extends { opaqueId: string }>(items: readonly T[]): T[] {
  return [...items].sort((left, right) =>
    left.opaqueId < right.opaqueId ? -1 : left.opaqueId > right.opaqueId ? 1 : 0,
  );
}

function decisionReason(decision: Decision, slots: readonly string[]): string {
  if (decision.winner !== null) {
    const total = decision.totals[decision.winner] ?? 0;
    const tiebreak = decision.tiebreak === null ? "" : `; tiebreak ${decision.tiebreak}`;
    return `winner ${decision.winner}: eligible; total ${total}${tiebreak}`;
  }
  if (slots.length === 1) {
    const only = slots[0] ?? "";
    const why = decision.reasons[only] ?? "no eligible candidate";
    return why.startsWith("review blocked:") ? why : `blocked: ${why}`;
  }
  return `blocked: ${slots.map((slot) => `${slot}=${decision.reasons[slot] ?? "no reason"}`).join("; ")}`;
}

/** One candidate whose producer finished, with everything the review needs. */
interface ProducedCandidate {
  candidate: ResolvedCandidate;
  slot: string;
  opaqueId: string;
  exec: ExecutionRow;
  artifact: ArtifactRow;
  artifactText: string;
  tokens: number;
  latencySeconds: number;
}

/** One candidate after its blind review, with the score (if any) it earned. */
interface ReviewedCandidate extends ProducedCandidate {
  reviewerExec: ExecutionRow;
  score: ScoreResult | null;
  reviewFailed: string | null;
  gates: GateResult[];
}

export function cursorOf(card: CardRow): CardCursor {
  return { state: card.state, stage: card.stage };
}

export function advanceCursor(cursor: CardCursor, intent: CardIntent): CardCursor {
  const result = applyIntent(intent, cursor);
  if (!result.ok) throw new EngineError("card", result.reason);
  return result.to;
}

export function transitionCard(
  store: ReturnType<typeof openStore>,
  key: string,
  cursor: CardCursor,
): CardRow {
  return wrapStore(() => store.transitionCard(key, cursor));
}

export function wrapStore<T>(action: () => T): T {
  try {
    return action();
  } catch (error) {
    if (error instanceof EngineError) throw error;
    if (error instanceof StoreError) throw new EngineError("store", error.message);
    throw new EngineError("store", messageOf(error));
  }
}

/**
 * How a failure from a dependency is classified. The origin decides the kind, never the text of the message, and
 * the reason written to the store is a fixed template: the exception's own message may hold a path, a secret or a
 * provider's wording, so it is never persisted. Quota names the harness (`fake`, `http`, ...), never the slot.
 */
export type FailureKind = "quota" | "infra" | "contract" | "blocked";

export function classifyDependencyFailure(
  harness: string,
  role: string,
  error: unknown,
): { kind: "quota" | "infra"; reason: string } {
  const message = error instanceof Error ? error.message : typeof error === "string" ? error : "";
  if (message.startsWith("quota: ")) {
    return { kind: "quota", reason: `quota: harness ${harness} held` };
  }
  return { kind: "infra", reason: `infra: ${role} failed` };
}

/** Finish one failed execution and record its problem once in one transaction; the reason is already a template. */
function failExecutionOnce(
  store: ReturnType<typeof openStore>,
  input: {
    cardKey: string;
    executionId: string;
    kind: FailureKind;
    reason: string;
    signature: string;
  },
): void {
  wrapStore(() =>
    store.transaction(() => {
      store.finishExecution(input.executionId, "failed", input.reason);
      store.recordProblemOnce({
        cardKey: input.cardKey,
        executionId: input.executionId,
        kind: input.kind,
        signature: input.signature,
        summary: input.reason,
      });
    }),
  );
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
  const store = openStore(dbPath, options.now === undefined ? {} : { now: options.now });
  const deps: SpecHarnessDeps = {
    produce: options.deps?.produce ?? produceFakeSpec,
    review: options.deps?.review ?? reviewBlindSpec,
  };
  try {
    return runSpecWithStore({
      dbPath,
      store,
      options,
      deps,
      checkpoint: options.checkpoint,
    });
  } finally {
    store.close();
  }
}

function runSpecWithStore(input: {
  dbPath: string;
  store: ReturnType<typeof openStore>;
  options: RunSpecOptions;
  deps: SpecHarnessDeps;
  checkpoint: SpecCheckpointHook | undefined;
}): RunSpecResult {
  const { dbPath, store, options, deps, checkpoint } = input;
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
      `card ${card.key} is stopped and cannot be started; use retry, restart spec or revise to resume it`,
    );
  }
  const existingView = readCardView(dbPath, card.key);
  if (existingView !== null && existingView.selections.length > 0) {
    const current = store.getCard(card.key) ?? card;
    return { card: current, view: existingView, idempotent: true };
  }
  // The blind key loads before anything else runs: a fresh card installs it race-safely,
  // while a card with persisted executions uses the strict loader, so a removed or replaced
  // key fails closed instead of issuing fresh identities for old rows.
  const hasExecutions = (existingView?.executions.length ?? 0) > 0;
  let blindKey: Buffer;
  try {
    blindKey = hasExecutions ? loadBlindKey(options.stateDir) : ensureBlindKey(options.stateDir);
  } catch (error) {
    if (error instanceof EngineError) throw error;
    throw new EngineError("blind", messageOf(error));
  }
  if (card.state !== "backlog" || card.columnName !== "backlog") {
    throw new EngineError(
      "card",
      `card ${card.key} is in ${card.columnName}/${card.state} and cannot be started; use retry, restart spec or revise to resume it`,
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

  transitionCard(store, currentCard.key, startCursor);
  const round = latestRound(existingView) + 1;
  return executeSpecRound({
    dbPath,
    store,
    card: currentCard,
    startCursor,
    setup,
    blindKey,
    round,
    feedback: [],
    deps,
    checkpoint,
    now: options.now,
  });
}

export interface ExecuteSpecRoundInput {
  dbPath: string;
  store: ReturnType<typeof openStore>;
  card: CardRow;
  startCursor: CardCursor;
  setup: SpecSetup;
  blindKey: Buffer;
  round: number;
  feedback: readonly string[];
  deps: SpecHarnessDeps;
  checkpoint?: SpecCheckpointHook | undefined;
  /** Clock accepted by engine callers that reach this round; the store itself is opened with the same clock. */
  now?: (() => number) | undefined;
}

export function executeSpecRound(input: ExecuteSpecRoundInput): RunSpecResult {
  const {
    dbPath,
    store,
    card: currentCard,
    startCursor,
    setup,
    blindKey,
    round,
    feedback,
    deps,
    checkpoint,
  } = input;
  const call = (point: SpecCheckpoint): void => checkpoint?.(point);
  call("round-start");
  const headSha = fakeRepositorySha(currentCard.repo, currentCard.key);
  const opaqueIds = opaqueIdsFor(
    blindKey,
    {
      cardKey: currentCard.key,
      generation: currentCard.generation,
      round,
      rubricDigest: setup.rubricDigest,
    },
    setup.candidates.map((entry) => entry.slot),
  );
  const opaqueOf = (slot: string): string => {
    const id = opaqueIds.get(slot);
    if (id === undefined) throw new EngineError("blind", `no opaque id for slot ${slot}`);
    return id;
  };

  // One producer execution per candidate, sequentially. A producer that fails or comes back
  // blocked only excludes its own slot; the remaining candidates still run.
  const produced: ProducedCandidate[] = [];
  const producerExecutions = new Map<string, ExecutionRow>();
  try {
    for (const resolved of setup.candidates) {
      const slot = resolved.slot;
      const harness = resolved.spec.harness;
      const candidateExec = startExecution(store, {
        cardKey: currentCard.key,
        dispatchKey: specDispatchKey(currentCard, "spec", slot, round),
        slot,
        candidate: resolved.personaName,
        attempt: 1,
        round,
      });
      producerExecutions.set(slot, candidateExec);
      const failProducer = (kind: FailureKind, reason: string): void => {
        failExecutionOnce(store, {
          cardKey: currentCard.key,
          executionId: candidateExec.id,
          kind,
          reason,
          signature: `dispatch/${kind}/${slot}`,
        });
      };
      try {
        call("producer-start");
        const envelope: TaskEnvelope = {
          schema_version: 1,
          execution_id: candidateExec.id,
          card_id: currentCard.key,
          generation: currentCard.generation,
          stage: "spec",
          attempt: 1,
          candidate: slot,
          issue: {
            number: fakeIssueNumber(currentCard.key),
            snapshot_sha256: fakeIssueDigest(currentCard.key),
          },
          repository: {
            base_sha: headSha,
            expected_head_sha: headSha,
          },
          profile: { name: resolved.spec.agent, sha256: resolved.digest },
          inputs: [],
          feedback: [...feedback],
          limits: { deadline_seconds: setup.config.runtime.standardTimeoutSeconds },
        };
        let envelopeErrors: string[];
        try {
          envelopeErrors = validateTaskEnvelope(envelope);
        } catch (error) {
          if (error instanceof SimulatedCrash) throw error;
          if (error instanceof EngineError && error.code === "store") throw error;
          envelopeErrors = ["invalid"];
        }
        if (envelopeErrors.length > 0) {
          failProducer("contract", "contract: TaskEnvelope is invalid");
          continue;
        }
        call("producer-before-dispatch");
        let output: FakeProducerOutput;
        try {
          output = deps.produce({
            key: currentCard.key,
            repo: currentCard.repo,
            title: currentCard.title,
            slot,
            executionId: candidateExec.id,
            skillsUsed: resolved.skillsUsed,
          });
        } catch (error) {
          if (error instanceof SimulatedCrash) throw error;
          if (error instanceof EngineError && error.code === "store") throw error;
          const failure = classifyDependencyFailure(harness, slot, error);
          failProducer(failure.kind, failure.reason);
          continue;
        }
        // Validate first: a malformed/blocked result is a contract failure whose free text is never shown.
        let resultErrors: string[];
        try {
          resultErrors = validateProducerResult(output.result);
        } catch (error) {
          if (error instanceof SimulatedCrash) throw error;
          if (error instanceof EngineError && error.code === "store") throw error;
          resultErrors = ["invalid"];
        }
        if (resultErrors.length > 0) {
          failProducer("contract", "contract: ProducerResult is invalid");
          continue;
        }
        if (output.result.execution_id !== candidateExec.id || output.result.stage !== "spec") {
          failProducer("contract", "contract: ProducerResult does not belong to this execution");
          continue;
        }
        if (output.result.status === "blocked") {
          // The prerequisite is free text from an untrusted result and is never persisted or displayed.
          failProducer("blocked", "producer blocked: prerequisite reported");
          continue;
        }
        call("producer-before-artifact");
        const artifact = wrapStore(() =>
          store.putArtifact({
            cardKey: currentCard.key,
            executionId: candidateExec.id,
            kind: output.artifactKind,
            data: new TextEncoder().encode(output.artifact),
          }),
        );
        call("producer-artifact");
        const producerPayload = {
          kind: "producer",
          round,
          feedback: [...feedback],
          artifact: {
            id: artifact.id,
            kind: artifact.kind,
            sha256: artifact.sha256,
            size: artifact.size,
          },
          producer_result: output.result,
          task_envelope: envelope,
          rubric: { path: setup.workflow.stages.Spec.rubric, sha256: setup.rubricDigest },
          rubric_sha256: setup.rubricDigest,
          persona: {
            agent: resolved.spec.agent,
            digest: resolved.digest,
            skills_used: resolved.skillsUsed,
          },
          persona_digest: resolved.digest,
          skills_used: resolved.skillsUsed,
          harness: resolved.spec.harness,
          tokens: output.tokens,
          latency_seconds: output.latencySeconds,
        };
        call("producer-before-receipt");
        wrapStore(() =>
          store.putReceipt({
            executionId: candidateExec.id,
            cardKey: currentCard.key,
            status: "succeeded",
            payload: producerPayload,
          }),
        );
        call("producer-receipt");
        call("producer-before-accept");
        finishExecution(store, candidateExec.id, "accepted", "succeeded");
        produced.push({
          candidate: resolved,
          slot,
          opaqueId: opaqueOf(slot),
          exec: candidateExec,
          artifact,
          artifactText: output.artifact,
          tokens: output.tokens,
          latencySeconds: output.latencySeconds,
        });
        call("producer-accepted");
      } catch (error) {
        if (error instanceof SimulatedCrash) throw error;
        if (error instanceof EngineError && error.code === "store") throw error;
        failProducer("infra", `infra: ${slot} failed`);
      }
    }

    // No producer reached the review: each failed producer execution already finished with its problem in one
    // transaction; this only transitions the card to blocked/spec without review, score or selection.
    if (produced.length === 0) {
      const blocked = advanceCursor(startCursor, { kind: "finish-stage", outcome: "blocked" });
      wrapStore(() =>
        store.transaction(() => {
          store.transitionCard(currentCard.key, blocked);
        }),
      );
      const view = readCardView(dbPath, currentCard.key);
      const finalCard = store.getCard(currentCard.key);
      if (view === null || finalCard === null) {
        throw new EngineError("state", `card ${currentCard.key} disappeared without review`);
      }
      return { card: finalCard, view, idempotent: false };
    }

    const reviewCursor = advanceCursor(startCursor, {
      kind: "enter-stage",
      stage: "spec-review",
    });
    transitionCard(store, currentCard.key, reviewCursor);
    call("reviewer-stage");

    // Reviews run in opaque order (sorted by candidateId, not by slot), one reviewer execution
    // per eligible candidate. A review that fails only excludes its own slot.
    const reviewOrder = sortReviewOrder(produced);
    const reviewed: ReviewedCandidate[] = [];
    for (const item of reviewOrder) {
      call("reviewer-before-start");
      const reviewerExec = startExecution(store, {
        cardKey: currentCard.key,
        dispatchKey: specDispatchKey(currentCard, "spec-review", item.opaqueId, round),
        slot: "reviewer",
        candidate: item.opaqueId,
        attempt: 1,
        round,
      });
      const failReviewer = (kind: FailureKind, reason: string): void => {
        failExecutionOnce(store, {
          cardKey: currentCard.key,
          executionId: reviewerExec.id,
          kind,
          reason,
          signature: `review/${kind}/${item.slot}`,
        });
        reviewed.push({
          ...item,
          reviewerExec,
          score: null,
          reviewFailed: reason,
          gates: [],
        });
      };
      try {
        call("reviewer-start");
        // The digest used to validate the reviewer's score is read back from the persisted
        // producer receipt, never recomputed.
        let rubricDigest: string;
        try {
          rubricDigest = storedRubricDigest(dbPath, item.exec.id);
        } catch (error) {
          if (error instanceof SimulatedCrash) throw error;
          if (error instanceof EngineError && error.code === "store") throw error;
          failReviewer("contract", "contract: reviewer receipt is invalid");
          continue;
        }
        const reviewerEnvelope: TaskEnvelope = {
          schema_version: 1,
          execution_id: reviewerExec.id,
          card_id: currentCard.key,
          generation: currentCard.generation,
          stage: "spec-review",
          attempt: 1,
          candidate: item.opaqueId,
          issue: {
            number: fakeIssueNumber(currentCard.key),
            snapshot_sha256: fakeIssueDigest(currentCard.key),
          },
          repository: { base_sha: headSha, expected_head_sha: headSha },
          profile: { name: setup.reviewer.spec.agent, sha256: setup.reviewer.digest },
          inputs: [{ kind: "spec", id: item.artifact.id, sha256: item.artifact.sha256 }],
          feedback: [...feedback],
          limits: { deadline_seconds: setup.config.runtime.standardTimeoutSeconds },
        };
        let reviewerEnvelopeErrors: string[];
        try {
          reviewerEnvelopeErrors = validateTaskEnvelope(reviewerEnvelope);
        } catch (error) {
          if (error instanceof SimulatedCrash) throw error;
          if (error instanceof EngineError && error.code === "store") throw error;
          reviewerEnvelopeErrors = ["invalid"];
        }
        if (reviewerEnvelopeErrors.length > 0) {
          failReviewer("contract", "contract: reviewer TaskEnvelope is invalid");
          continue;
        }
        let blind: BlindReviewRequest;
        try {
          blind = buildBlindReviewRequest({
            candidateId: item.opaqueId,
            artifact: {
              kind: "spec",
              digest: item.artifact.sha256,
              text: item.artifactText,
            },
            rubric: setup.rubric,
            rubricSha256: rubricDigest,
            envelope: reviewerEnvelope,
          });
        } catch (error) {
          if (error instanceof SimulatedCrash) throw error;
          if (error instanceof EngineError && error.code === "store") throw error;
          failReviewer("contract", "contract: BlindReviewRequest is invalid");
          continue;
        }
        call("before-review");
        let rawScore: unknown;
        try {
          rawScore = deps.review(blind);
        } catch (error) {
          if (error instanceof SimulatedCrash) throw error;
          if (error instanceof EngineError && error.code === "store") throw error;
          const failure = classifyDependencyFailure(setup.reviewer.spec.harness, "reviewer", error);
          failReviewer(failure.kind, failure.reason);
          continue;
        }
        call("after-review");
        const expected: ScoreExpectation = {
          expectedCandidate: item.opaqueId,
          expectedExecutionId: reviewerEnvelope.execution_id,
          expectedStage: "spec-review",
          expectedInputs: reviewerEnvelope.inputs,
          expectedHeadSha: reviewerEnvelope.repository.expected_head_sha,
        };
        let score: ScoreResult;
        try {
          score = validateSpecScore({
            rubric: setup.rubric,
            rubricDigest,
            rawScore,
            expected,
          });
        } catch (error) {
          if (error instanceof SimulatedCrash) throw error;
          if (error instanceof EngineError && error.code === "store") throw error;
          failReviewer("contract", "contract: reviewer score is invalid");
          continue;
        }
        const categoryScores: Array<{ category: string; score: number; evidence: string }> = [];
        if (score.status === "scored") {
          let missingCategory = false;
          for (const category of setup.rubric.categories) {
            const categoryScore = score.categories[category.id];
            if (categoryScore === undefined) {
              missingCategory = true;
              break;
            }
            categoryScores.push({
              category: category.id,
              score: categoryScore.score,
              evidence: categoryScore.evidence,
            });
          }
          if (missingCategory) {
            failReviewer("contract", "contract: reviewer score is invalid");
            continue;
          }
        }
        // Gates run after the review, so gate feedback survives in the persisted selection.
        const gates = runGates(setup.rubric, { text: item.artifactText, contractValid: true });
        const reviewerPayload = {
          kind: "reviewer",
          round,
          feedback: [...feedback],
          blind: {
            candidate_id: item.opaqueId,
            artifact_sha256: item.artifact.sha256,
            rubric_sha256: rubricDigest,
          },
          rubric_sha256: rubricDigest,
          reviewer_envelope: reviewerEnvelope,
          score: {
            raw: rawScore,
            normalized: scoreWire(score),
          },
          gates,
          decision: null,
          persona: {
            agent: setup.reviewer.spec.agent,
            digest: setup.reviewer.digest,
            skills_used: setup.reviewer.skillsUsed,
          },
          persona_digest: setup.reviewer.digest,
          skills_used: setup.reviewer.skillsUsed,
          harness: setup.reviewer.spec.harness,
        };
        call("reviewer-before-receipt");
        wrapStore(() =>
          store.putReceipt({
            executionId: reviewerExec.id,
            cardKey: currentCard.key,
            status: score.status,
            payload: reviewerPayload,
          }),
        );
        call("reviewer-receipt");
        if (score.status === "scored") {
          for (const category of categoryScores) {
            wrapStore(() =>
              store.putScore({
                executionId: reviewerExec.id,
                category: category.category,
                score: category.score,
                evidence: category.evidence,
              }),
            );
          }
          call("reviewer-scores");
          call("reviewer-before-accept");
          finishExecution(store, reviewerExec.id, "accepted", "reviewed");
        } else {
          call("reviewer-scores");
          call("reviewer-before-accept");
          finishExecution(
            store,
            reviewerExec.id,
            "accepted",
            `review blocked: ${score.prerequisite}`,
          );
        }
        reviewed.push({ ...item, reviewerExec, score, reviewFailed: null, gates });
        call("reviewer-accepted");
      } catch (error) {
        if (error instanceof SimulatedCrash) throw error;
        if (error instanceof EngineError && error.code === "store") throw error;
        failReviewer("infra", "infra: reviewer failed");
      }
    }

    // One selection for the whole round. Persisted receipts and scores keep the opaque id;
    // the kernel receives an internal copy of each score with candidate set back to the slot.
    const slots = setup.candidates.map((entry) => entry.slot);
    const reviewedBySlot = new Map(reviewed.map((entry) => [entry.slot, entry]));
    const evidences: CandidateEvidence[] = slots.map((slot) => {
      const entry = reviewedBySlot.get(slot);
      if (entry === undefined) {
        return {
          slot,
          digest: "",
          gates: [],
          score: null,
          reviewFailed: null,
          tokens: 0,
          latencySeconds: 0,
          size: 0,
        };
      }
      return {
        slot,
        digest: entry.artifact.sha256,
        gates: entry.gates,
        score: entry.score === null ? null : { ...entry.score, candidate: slot },
        reviewFailed: entry.reviewFailed,
        tokens: entry.tokens,
        latencySeconds: entry.latencySeconds,
        size: entry.artifact.size,
      };
    });
    let decision: Decision;
    try {
      decision = select(setup.rubric, evidences);
    } catch (error) {
      throw new EngineError("selection", messageOf(error));
    }
    const winnerExecution =
      decision.winner === null ? null : (producerExecutions.get(decision.winner)?.id ?? null);
    const primaryArtifact =
      decision.winner === null
        ? reviewed[0]?.artifact
        : (reviewedBySlot.get(decision.winner)?.artifact ?? reviewed[0]?.artifact);
    const selection: Pick<SelectionRow, "cardKey" | "round" | "winnerExecution" | "reason"> = {
      cardKey: currentCard.key,
      round,
      winnerExecution,
      reason: decisionReason(decision, slots),
    };
    call("before-selection");
    wrapStore(() =>
      store.recordSelection({
        ...selection,
        digests: {
          artifact: primaryArtifact?.sha256 ?? "",
          rubric: setup.rubricDigest,
          candidates: decision.digests,
          eligible: decision.eligible,
          totals: decision.totals,
          tiebreak: decision.tiebreak,
          feedback: decision.feedback,
        },
      }),
    );
    call("after-selection");
    const finalIntent: CardIntent =
      decision.winner === null
        ? { kind: "finish-stage", outcome: "blocked" }
        : setup.workflow.handoff === "manual"
          ? { kind: "await-approval" }
          : { kind: "finish-stage", outcome: "done" };
    const finalCursor = advanceCursor(reviewCursor, finalIntent);
    call("before-transition");
    transitionCard(store, currentCard.key, finalCursor);
    call("after-transition");

    const view = readCardView(dbPath, currentCard.key);
    const finalCard = store.getCard(currentCard.key);
    if (view === null || finalCard === null) {
      throw new EngineError("state", `card ${currentCard.key} disappeared after the decision`);
    }
    return { card: finalCard, view, idempotent: false };
  } catch (error) {
    if (error instanceof SimulatedCrash) throw error;
    const storeFailure =
      error instanceof StoreError || (error instanceof EngineError && error.code === "store");
    try {
      const current = store.getCard(currentCard.key);
      if (current !== null && current.state === "running") {
        const finished = applyIntent(
          { kind: "finish-stage", outcome: "blocked" },
          cursorOf(current),
        );
        if (finished.ok) {
          wrapStore(() =>
            store.transaction(() => {
              const view = store.cardView(currentCard.key);
              const running = view?.executions.filter((entry) => entry.status === "running") ?? [];
              const reason = "infra: run failed";
              for (const execution of running) {
                store.finishExecution(execution.id, "failed", reason);
                if (!storeFailure) {
                  store.recordProblemOnce({
                    cardKey: currentCard.key,
                    executionId: execution.id,
                    kind: "infra",
                    signature: `run/infra/${execution.slot}`,
                    summary: reason,
                  });
                }
              }
              store.transitionCard(currentCard.key, finished.to);
            }),
          );
        }
      }
    } catch {
      // Preserve the original failure.
    }
    throw error;
  }
}
