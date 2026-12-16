/**
 * Operator commands: the CLI writes a `command` request, the engine drains it once and records
 * `ok` or `error: <reason>`; every state/stage change goes through kernel `applyIntent`.
 */

import { produceFakeSpec, reviewBlindSpec } from "../../harness/src/index.ts";
import {
  applyIntent,
  type CardCursor,
  type Command,
  validate as validateCommand,
} from "../../kernel/src/commands.ts";
import { type CardRow, openStore, type RequestRow, type Store } from "../../store/src/index.ts";
import { ensureBlindKey, loadBlindKey } from "./blind.ts";
import { executeStopCard } from "./cards.ts";
import { EngineError } from "./errors.ts";
import { type CardView, stateDbPath } from "./read.ts";
import {
  advanceCursor,
  cursorOf,
  executeSpecRound,
  latestRound,
  loadSpecSetup,
  type SpecCheckpointHook,
  type SpecHarnessDeps,
  wrapStore,
} from "./spec.ts";

export const COMMAND_REQUEST_KIND = "command";

export interface CommandRequestPayload {
  command: Command;
  configPath?: string;
  pluginDirs?: string[];
  workflowName?: string | null;
}

export interface EnqueueCommandRequestOptions {
  stateDir: string;
  cardKey: string;
  command: Command;
  configPath?: string | undefined;
  pluginDirs?: readonly string[] | undefined;
  workflowName?: string | null | undefined;
  now?: (() => number) | undefined;
}

export interface ExecuteCommandOptions {
  stateDir: string;
  cardKey: string;
  command: Command;
  configPath?: string | undefined;
  pluginDirs?: readonly string[] | undefined;
  workflowName?: string | null | undefined;
  deps?: Partial<SpecHarnessDeps> | undefined;
  checkpoint?: SpecCheckpointHook | undefined;
  now?: (() => number) | undefined;
}

export interface CommandResult {
  card: CardRow;
  view: CardView;
  cancelledExecutions: string[];
}

export interface DrainCommandOptions {
  stateDir: string;
  deps?: Partial<SpecHarnessDeps> | undefined;
  checkpoint?: SpecCheckpointHook | undefined;
  now?: (() => number) | undefined;
}

export interface CommandDrainResult {
  requestId: number;
  cardKey: string | null;
  ok: boolean;
  outcome: string;
  card?: CardRow;
  view?: CardView;
  cancelledExecutions?: string[];
  error?: string;
  recovered?: boolean;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function payloadOf(options: EnqueueCommandRequestOptions): CommandRequestPayload {
  const payload: CommandRequestPayload = { command: options.command };
  if (options.configPath !== undefined) payload.configPath = options.configPath;
  if (options.pluginDirs !== undefined) payload.pluginDirs = [...options.pluginDirs];
  if (options.workflowName !== undefined && options.workflowName !== null) {
    payload.workflowName = options.workflowName;
  }
  return payload;
}

/** Queue one syntactically valid command request; the consumer records the outcome and effect. */
export function enqueueCommandRequest(options: EnqueueCommandRequestOptions): number {
  const invalid = validateCommand(options.command);
  if (invalid !== null) throw new EngineError("input", invalid);
  if (options.cardKey.length === 0)
    throw new EngineError("input", "command request needs a card key");
  if (options.configPath !== undefined && options.configPath.trim().length === 0) {
    throw new EngineError("input", "configPath must be a non-empty string");
  }
  if (options.pluginDirs !== undefined) {
    for (const dir of options.pluginDirs) {
      if (dir.trim().length === 0) {
        throw new EngineError("input", "pluginDirs entries must be non-empty strings");
      }
    }
  }
  if (options.workflowName !== undefined && options.workflowName !== null) {
    if (options.workflowName.trim().length === 0) {
      throw new EngineError("input", "workflowName must be a non-empty string or null");
    }
  }
  const store = openStore(
    stateDbPath(options.stateDir),
    options.now === undefined ? {} : { now: options.now },
  );
  try {
    if (store.getCard(options.cardKey) === null) {
      throw new EngineError("card", `card ${options.cardKey} is not on the board`);
    }
    return store.enqueueRequest(COMMAND_REQUEST_KIND, options.cardKey, payloadOf(options));
  } finally {
    store.close();
  }
}

function parsePayload(raw: string): CommandRequestPayload {
  let value: unknown;
  try {
    value = JSON.parse(raw) as unknown;
  } catch {
    throw new EngineError("input", "command request payload is not valid JSON");
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new EngineError("input", "command request payload must be an object");
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!["command", "configPath", "pluginDirs", "workflowName"].includes(key)) {
      throw new EngineError(
        "input",
        `command request payload has unknown field ${JSON.stringify(key)}`,
      );
    }
  }
  const commandRaw = record.command;
  if (commandRaw === null || typeof commandRaw !== "object" || Array.isArray(commandRaw)) {
    throw new EngineError("input", "command request payload needs a command object");
  }
  const commandRecord = commandRaw as Record<string, unknown>;
  for (const key of Object.keys(commandRecord)) {
    if (key !== "kind" && key !== "arg") {
      throw new EngineError(
        "input",
        `command request command has unknown field ${JSON.stringify(key)}`,
      );
    }
  }
  if (typeof commandRecord.kind !== "string") {
    throw new EngineError("input", "command request command.kind must be a string");
  }
  if (commandRecord.arg !== null && typeof commandRecord.arg !== "string") {
    throw new EngineError("input", "command request command.arg must be a string or null");
  }
  const command: Command = {
    kind: commandRecord.kind as Command["kind"],
    arg: commandRecord.arg === null ? null : commandRecord.arg,
  };
  const invalid = validateCommand(command);
  if (invalid !== null) throw new EngineError("input", invalid);
  const payload: CommandRequestPayload = { command };
  if (record.configPath !== undefined) {
    if (typeof record.configPath !== "string" || record.configPath.trim().length === 0) {
      throw new EngineError("input", "command request configPath must be a non-empty string");
    }
    payload.configPath = record.configPath;
  }
  if (record.pluginDirs !== undefined) {
    if (!Array.isArray(record.pluginDirs)) {
      throw new EngineError("input", "command request pluginDirs must be an array of strings");
    }
    const dirs: string[] = [];
    for (const entry of record.pluginDirs) {
      if (typeof entry !== "string" || entry.trim().length === 0) {
        throw new EngineError(
          "input",
          "command request pluginDirs entries must be non-empty strings",
        );
      }
      dirs.push(entry);
    }
    payload.pluginDirs = dirs;
  }
  if (record.workflowName !== undefined && record.workflowName !== null) {
    if (typeof record.workflowName !== "string" || record.workflowName.trim().length === 0) {
      throw new EngineError(
        "input",
        "command request workflowName must be a non-empty string or null",
      );
    }
    payload.workflowName = record.workflowName;
  }
  return payload;
}

function commandCursor(command: Command, cursor: CardCursor): CardCursor {
  const result = applyIntent(command, cursor);
  if (!result.ok) throw new EngineError("card", result.reason);
  return result.to;
}

function requireCard(store: Store, key: string): CardRow {
  const card = store.getCard(key);
  if (card === null) throw new EngineError("card", `card ${key} is not on the board`);
  return card;
}

function finishRunningInTransaction(
  store: Store,
  key: string,
  reasonFor: (executionId: string) => string,
): { cancelledExecutions: string[] } {
  const view = store.cardView(key);
  const running = view?.executions.filter((execution) => execution.status === "running") ?? [];
  for (const execution of running) {
    store.finishExecution(execution.id, "cancelled", reasonFor(execution.id));
  }
  return { cancelledExecutions: running.map((execution) => execution.id) };
}

function executeApprove(
  store: Store,
  card: CardRow,
  command: Command,
  cursor: CardCursor,
): CommandResult {
  const target = commandCursor(command, cursor);
  const view = store.cardView(card.key);
  const selection = view?.selections.find((entry) => entry.id === command.arg);
  if (selection === undefined) {
    throw new EngineError(
      "card",
      `card ${card.key} has no selection ${JSON.stringify(command.arg)} to approve`,
    );
  }
  if (selection.winnerExecution === null) {
    throw new EngineError(
      "card",
      `selection ${JSON.stringify(command.arg)} has no winner and cannot be approved`,
    );
  }
  const result = store.transaction(() => {
    const { cancelledExecutions } = finishRunningInTransaction(
      store,
      card.key,
      () => "ended by approve",
    );
    const updated = store.transitionCard(card.key, target);
    const after = store.cardView(card.key);
    return { card: updated, view: after, cancelledExecutions };
  });
  if (result.view === null) {
    throw new EngineError("state", `card ${card.key} disappeared after approve`);
  }
  return result as CommandResult;
}

function executeDiscard(
  store: Store,
  card: CardRow,
  command: Command,
  cursor: CardCursor,
): CommandResult {
  const target = commandCursor(command, cursor);
  const result = store.transaction(() => {
    const { cancelledExecutions } = finishRunningInTransaction(store, card.key, () =>
      command.arg === null ? "discarded by operator" : `discarded by operator: ${command.arg}`,
    );
    const updated = store.transitionCard(card.key, target);
    const after = store.cardView(card.key);
    return { card: updated, view: after, cancelledExecutions };
  });
  if (result.view === null) {
    throw new EngineError("state", `card ${card.key} disappeared after discard`);
  }
  return result as CommandResult;
}

function executeSpecCommand(
  store: Store,
  dbPath: string,
  options: ExecuteCommandOptions,
  card: CardRow,
): CommandResult {
  const { command } = options;
  if (command.kind === "restart" && command.arg !== "spec") {
    throw new EngineError(
      "phase",
      `restart ${command.arg} is not supported until R3; only restart spec is implemented`,
    );
  }
  const cursor = cursorOf(card);
  const commandCursorAfter = commandCursor(command, cursor);
  const startCursor = advanceCursor(commandCursorAfter, { kind: "enter-stage", stage: "spec" });
  const view = store.cardView(card.key);
  const setup = loadSpecSetup({
    configPath: options.configPath ?? "patrol.yaml",
    pluginDirs: options.pluginDirs ?? ["plugins"],
    workflowName: options.workflowName ?? card.workflow,
  });
  const hasExecutions = (view?.executions.length ?? 0) > 0;
  let blindKey: Buffer;
  try {
    blindKey = hasExecutions ? loadBlindKey(options.stateDir) : ensureBlindKey(options.stateDir);
  } catch (error) {
    if (error instanceof EngineError) throw error;
    throw new EngineError("blind", messageOf(error));
  }
  const round = latestRound(view) + 1;
  const feedback = command.kind === "revise" ? [command.arg ?? ""] : [];
  const started = wrapStore(() =>
    store.transaction(() => {
      const currentView = store.cardView(card.key);
      const running =
        currentView?.executions.filter((execution) => execution.status === "running") ?? [];
      for (const execution of running) {
        store.finishExecution(
          execution.id,
          "failed",
          `stale running execution ended before round ${round}`,
        );
      }
      if (setup.workflow.name !== card.workflow) {
        store.putCard({
          key: card.key,
          repo: card.repo,
          title: card.title,
          description: card.description,
          workflow: setup.workflow.name,
        });
      }
      return store.transitionCard(card.key, startCursor);
    }),
  );
  const result = executeSpecRound({
    dbPath,
    store,
    card: started,
    startCursor,
    setup,
    blindKey,
    round,
    feedback,
    deps: {
      produce: options.deps?.produce ?? produceFakeSpec,
      review: options.deps?.review ?? reviewBlindSpec,
    },
    checkpoint: options.checkpoint,
    now: options.now,
  });
  return { card: result.card, view: result.view, cancelledExecutions: [] };
}

function executeCommandWithStore(
  store: Store,
  dbPath: string,
  options: ExecuteCommandOptions,
): CommandResult {
  const invalid = validateCommand(options.command);
  if (invalid !== null) throw new EngineError("input", invalid);
  const card = requireCard(store, options.cardKey);
  const cursor = cursorOf(card);
  switch (options.command.kind) {
    case "stop":
      return executeStopCard(store, card.key);
    case "approve":
      return executeApprove(store, card, options.command, cursor);
    case "discard":
      return executeDiscard(store, card, options.command, cursor);
    case "retry":
    case "revise":
    case "restart":
      return executeSpecCommand(store, dbPath, options, card);
    default:
      throw new EngineError(
        "input",
        `${options.command.kind} is not an operator card command in this build`,
      );
  }
}

/** Execute one command against the store; callers that need requests go through drainCommandRequests. */
export function executeCommand(options: ExecuteCommandOptions): CommandResult {
  const dbPath = stateDbPath(options.stateDir);
  const store = openStore(dbPath, options.now === undefined ? {} : { now: options.now });
  try {
    return executeCommandWithStore(store, dbPath, options);
  } finally {
    store.close();
  }
}

/** Consume every pending `command` request exactly once, completing each with ok or an error outcome. */
export function drainCommandRequests(options: DrainCommandOptions): CommandDrainResult[] {
  const dbPath = stateDbPath(options.stateDir);
  const store = openStore(dbPath, options.now === undefined ? {} : { now: options.now });
  try {
    const results: CommandDrainResult[] = [];
    // A claimed row without an outcome came from a consumer that died mid-request. Never reapply it:
    // close it with an explicit interrupted outcome so no request stays open forever.
    const stale: RequestRow[] = store.unhandledClaimedRequests(COMMAND_REQUEST_KIND);
    for (const row of stale) {
      const outcome = "error: interrupted before completion";
      store.completeRequest(row.id, outcome);
      results.push({
        requestId: row.id,
        cardKey: row.cardKey,
        ok: false,
        outcome,
        error: "interrupted before completion",
        recovered: true,
      });
    }
    for (;;) {
      const request = store.claimRequest(COMMAND_REQUEST_KIND);
      if (request === null) break;
      let result: CommandDrainResult;
      let outcome = "ok";
      try {
        if (request.cardKey === null || request.cardKey.length === 0) {
          throw new EngineError("input", "command request has no card key");
        }
        const payload = parsePayload(request.payload);
        const executed = executeCommandWithStore(store, dbPath, {
          stateDir: options.stateDir,
          cardKey: request.cardKey,
          command: payload.command,
          configPath: payload.configPath,
          pluginDirs: payload.pluginDirs,
          workflowName: payload.workflowName,
          deps: options.deps,
          checkpoint: options.checkpoint,
          now: options.now,
        });
        result = {
          requestId: request.id,
          cardKey: request.cardKey,
          ok: true,
          outcome,
          card: executed.card,
          view: executed.view,
          cancelledExecutions: executed.cancelledExecutions,
        };
      } catch (error) {
        const message = messageOf(error);
        outcome = `error: ${message}`;
        result = {
          requestId: request.id,
          cardKey: request.cardKey,
          ok: false,
          outcome,
          error: message,
        };
      }
      store.completeRequest(request.id, outcome);
      if (result.ok && result.cardKey !== null) {
        const refreshed = store.cardView(result.cardKey);
        if (refreshed !== null) {
          result.view = refreshed;
          result.card = refreshed.card;
        }
      }
      results.push(result);
    }
    return results;
  } finally {
    store.close();
  }
}
