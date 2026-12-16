/** Card lifecycle commands that only touch the board and executions: `add` and `stop`. */

import { REPO_NAME, WORKFLOW_NAME } from "../../config/src/index.ts";
import { applyIntent, type CardCursor } from "../../kernel/src/commands.ts";
import { type CardRow, openStore } from "../../store/src/index.ts";
import { EngineError } from "./errors.ts";
import { type CardView, stateDbPath } from "./read.ts";

export interface AddCardOptions {
  stateDir: string;
  key: string;
  repo: string;
  title: string;
  description?: string;
  workflow?: string;
}

export interface StopCardOptions {
  stateDir: string;
  cardKey: string;
}

export interface StopCardResult {
  card: CardRow;
  view: CardView;
  cancelledExecutions: string[];
}

export function terminalStopReason(card: CardRow): string | null {
  if (card.state === "done") {
    return `card ${card.key} is done and cannot be stopped`;
  }
  if (card.state === "discarded") {
    return `card ${card.key} is discarded and cannot be stopped`;
  }
  if (card.state === "stopped") {
    return `card ${card.key} is already stopped and cannot be stopped`;
  }
  return null;
}

export function addCard(options: AddCardOptions): CardRow {
  const key = options.key.trim();
  const repo = options.repo.trim();
  const title = options.title.trim();
  const workflow = (options.workflow ?? "default").trim();
  if (key.length === 0) throw new EngineError("input", "card key must be a non-empty string");
  if (!REPO_NAME.test(repo)) {
    throw new EngineError("input", `repository ${JSON.stringify(repo)} must be <owner>/<name>`);
  }
  if (title.length === 0) throw new EngineError("input", "card title must be a non-empty string");
  if (!WORKFLOW_NAME.test(workflow)) {
    throw new EngineError(
      "input",
      `workflow name ${JSON.stringify(workflow)} must match ^[a-z][a-z0-9-]{0,30}$`,
    );
  }
  const store = openStore(stateDbPath(options.stateDir));
  try {
    return store.ensureCard({
      key,
      repo,
      title,
      description: options.description ?? "",
      workflow,
    });
  } finally {
    store.close();
  }
}

export function executeStopCard(
  store: ReturnType<typeof openStore>,
  cardKey: string,
): StopCardResult {
  const card = store.getCard(cardKey);
  if (card === null) {
    throw new EngineError("card", `card ${cardKey} is not on the board`);
  }
  const refusal = terminalStopReason(card);
  if (refusal !== null) throw new EngineError("card", refusal);
  const cursor: CardCursor = { state: card.state, stage: card.stage };
  const intent = applyIntent({ kind: "stop", arg: null }, cursor);
  if (!intent.ok) throw new EngineError("card", intent.reason);
  // Finishing the running executions and transitioning the card are one unit: a crash or a refused
  // transition cannot leave an execution cancelled while the card still claims to be running.
  const result = store.transaction(() => {
    const view = store.cardView(card.key);
    const running = view?.executions.filter((execution) => execution.status === "running") ?? [];
    for (const execution of running) {
      store.finishExecution(execution.id, "cancelled", "stopped by operator");
    }
    const stopped = store.transitionCard(card.key, intent.to);
    const after = store.cardView(card.key);
    return {
      card: stopped,
      view: after,
      cancelledExecutions: running.map((execution) => execution.id),
    };
  });
  if (result.view === null) {
    throw new EngineError("state", `card ${card.key} disappeared after stop`);
  }
  return result as StopCardResult;
}

export function stopCard(options: StopCardOptions): StopCardResult {
  const store = openStore(stateDbPath(options.stateDir));
  try {
    return executeStopCard(store, options.cardKey);
  } finally {
    store.close();
  }
}
