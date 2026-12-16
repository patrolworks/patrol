import { STAGES, type Stage } from "../../contracts/src/index.ts";

/** Operator commands: syntactic rules, permission rules and the basic card-state transitions. */

export const MAX_FEEDBACK = 16 * 1024;
export const MAX_DISCARD_REASON = 500;
const WRITERS = new Set(["admin", "maintain", "write"]);

export const COMMAND_KINDS = [
  "add",
  "start",
  "approve",
  "retry",
  "revise",
  "restart",
  "stop",
  "discard",
  "review",
  "fix",
  "improve",
  "deploy",
  "deploy-confirm",
] as const;
export type CommandKind = (typeof COMMAND_KINDS)[number];
export type Command = { kind: CommandKind; arg: string | null };

export type Comment = {
  id: number;
  author: string;
  author_is_bot: boolean;
  body: string;
  created_at: number;
  updated_at: number;
};

export const CARD_STATES = [
  "backlog",
  "running",
  "awaiting-approval",
  "blocked",
  "ready",
  "deploying",
  "done",
  "stopped",
  "discarded",
] as const;
export type CardState = (typeof CARD_STATES)[number];

export const CARD_COLUMNS = [
  "backlog",
  "ready",
  "running",
  "review",
  "done",
  "blocked",
  "discarded",
] as const;
export type CardColumn = (typeof CARD_COLUMNS)[number];

/** The single state-to-column map; column_name is only a cache derived from CardState through this table. */
export const COLUMN_OF_STATE: Readonly<Record<CardState, CardColumn>> = {
  backlog: "backlog",
  ready: "ready",
  running: "running",
  "awaiting-approval": "review",
  blocked: "blocked",
  deploying: "running",
  stopped: "blocked",
  done: "done",
  discarded: "discarded",
};

export function columnOf(state: CardState): CardColumn {
  const column = (COLUMN_OF_STATE as Readonly<Record<string, CardColumn | undefined>>)[state];
  if (column === undefined) throw new Error(`unknown card state ${JSON.stringify(state)}`);
  return column;
}

export function isCardState(value: unknown): value is CardState {
  return typeof value === "string" && (CARD_STATES as readonly string[]).includes(value);
}

export function isStage(value: unknown): value is Stage {
  return typeof value === "string" && (STAGES as readonly string[]).includes(value);
}

/** A card's canonical state and workflow stage; `stage` is independent of the board column. */
export type CardCursor = {
  state: CardState;
  stage: Stage | null;
};

/** Runtime validation shared by the store and callers that construct a cursor from persistence. */
export function validateCardCursor(cursor: CardCursor): string | null {
  if (!isCardState(cursor.state)) return `invalid card state ${JSON.stringify(cursor.state)}`;
  if (cursor.stage !== null && !isStage(cursor.stage)) {
    return `invalid card stage ${JSON.stringify(cursor.stage)}`;
  }
  return null;
}

export type CardIntent =
  | Command
  | { kind: "enter-stage"; stage: Stage }
  | { kind: "finish-stage"; outcome: "done" | "blocked" }
  | { kind: "await-approval" };

export type CardIntentResult =
  | { ok: true; intent: CardIntent; from: CardCursor; to: CardCursor }
  | { ok: false; intent: CardIntent; reason: string };

const NO_ARGUMENT: readonly CommandKind[] = ["add", "retry", "stop", "review", "deploy-confirm"];

export function hasWritePermission(permission: string): boolean {
  return WRITERS.has(permission);
}

/** The syntactic rules of a command, the same for a comment, the CLI and the console. Null when well formed. */
export function validate(command: Command): string | null {
  const { kind, arg } = command;
  if (kind === "discard") {
    if (arg !== null && /[\r\n]/.test(arg)) return "discard reason must be a single line";
    return arg === null || new TextEncoder().encode(arg).length <= MAX_DISCARD_REASON
      ? null
      : "discard reason is over 500 bytes";
  }
  // A comment says `/deploy confirm`; the CLI and the console say `deploy-confirm`. Both confirm.
  if (kind === "deploy")
    return arg === null || arg === "confirm" ? null : "deploy takes no argument or confirm";
  if (kind === "start") {
    return arg === null || (arg.length > 0 && !/\s/.test(arg))
      ? null
      : "start takes at most one workflow name";
  }
  if (kind === "improve") {
    return arg === null || new TextEncoder().encode(arg).length <= MAX_FEEDBACK
      ? null
      : "improve text is over 16 KiB";
  }
  if (kind === "fix") {
    return arg === null || new TextEncoder().encode(arg).length <= MAX_FEEDBACK
      ? null
      : "fix text is over 16 KiB";
  }
  if (NO_ARGUMENT.includes(kind)) return arg === null ? null : `${kind} takes no argument`;
  if (kind === "approve") return arg && !/\s/.test(arg) ? null : "approve needs a selection id";
  if (kind === "restart") {
    return arg === "spec" || arg === "plan" || arg === "build"
      ? null
      : "restart needs spec, plan or build";
  }
  if (!arg) return "revise needs the feedback";
  return new TextEncoder().encode(arg).length > MAX_FEEDBACK
    ? "revise feedback is over 16 KiB"
    : null;
}

export function parse(body: string): Command | null {
  const normalized = body.replaceAll("\r\n", "\n");
  const breakAt = normalized.indexOf("\n");
  const first = (breakAt === -1 ? normalized : normalized.slice(0, breakAt)).trimEnd();
  const rest = breakAt === -1 ? "" : normalized.slice(breakAt + 1);
  const space = first.indexOf(" ");
  const word = space === -1 ? first : first.slice(0, space);
  const arg = (space === -1 ? "" : first.slice(space + 1)).trim();
  const command = candidate(word, arg, rest);
  return command && validate(command) === null ? command : null;
}

function candidate(word: string, arg: string, rest: string): Command | null {
  switch (word) {
    case "/add":
    case "/retry":
    case "/stop":
    case "/review":
    case "/deploy-confirm":
      return { kind: word.slice(1) as CommandKind, arg: arg || null };
    case "/deploy":
      return { kind: "deploy", arg: arg || null };
    case "/discard":
      return { kind: "discard", arg: arg || null };
    case "/start":
    case "/approve":
    case "/restart":
    case "/improve":
      return { kind: word.slice(1) as CommandKind, arg: arg || null };
    case "/fix": {
      const text = [arg, rest.trim()].filter((part) => part.length > 0).join("\n");
      return { kind: "fix", arg: text || null };
    }
    case "/revise": {
      const text = [arg, rest.trim()].filter((part) => part.length > 0).join("\n");
      return { kind: "revise", arg: text };
    }
    default:
      return null;
  }
}

export function authorize(
  comment: Comment,
  opts: { operators: ReadonlySet<string>; permission: string; bot_login: string },
): boolean {
  const operators = new Set([...opts.operators].map((operator) => operator.toLowerCase()));
  return (
    !comment.author_is_bot &&
    comment.author.toLowerCase() !== opts.bot_login.toLowerCase() &&
    comment.updated_at === comment.created_at &&
    operators.has(comment.author.toLowerCase()) &&
    hasWritePermission(opts.permission)
  );
}

const STATE_RULES: Record<
  CommandKind,
  { allowed: readonly CardState[]; next: CardState | "same" }
> = {
  add: { allowed: ["backlog"], next: "backlog" },
  start: { allowed: ["backlog", "stopped"], next: "running" },
  approve: { allowed: ["awaiting-approval"], next: "running" },
  retry: { allowed: ["blocked", "stopped"], next: "running" },
  revise: { allowed: ["awaiting-approval", "blocked", "ready", "stopped"], next: "running" },
  restart: {
    allowed: ["running", "awaiting-approval", "blocked", "ready", "stopped", "deploying"],
    next: "running",
  },
  stop: {
    allowed: ["backlog", "ready", "running", "awaiting-approval", "blocked", "deploying"],
    next: "stopped",
  },
  discard: {
    allowed: [
      "backlog",
      "running",
      "awaiting-approval",
      "blocked",
      "ready",
      "stopped",
      "deploying",
    ],
    next: "discarded",
  },
  review: { allowed: ["ready", "done"], next: "same" },
  fix: { allowed: ["ready", "done"], next: "running" },
  improve: { allowed: ["backlog", "done"], next: "running" },
  deploy: { allowed: ["done"], next: "deploying" },
  "deploy-confirm": { allowed: ["deploying"], next: "done" },
};

function commandStateError(command: Command, state: CardState): string | null {
  const rule = STATE_RULES[command.kind];
  if (!rule.allowed.includes(state)) {
    return `${command.kind} is not allowed in state ${state} (allowed: ${rule.allowed.join(", ")})`;
  }
  return null;
}

function commandTransition(command: Command, state: CardState): CardState | null {
  const rule = STATE_RULES[command.kind];
  if (!rule.allowed.includes(state)) return null;
  return rule.next === "same" ? state : rule.next;
}

function copyCursor(cursor: CardCursor): CardCursor {
  return { state: cursor.state, stage: cursor.stage };
}

/**
 * The single card-state/stage transition function for operator commands and workflow stage intents.
 * Commands keep their syntax/state rules (D1: `stop` is allowed from backlog and ready as well);
 * `enter-stage` only runs while the card is running and replaces the stage; `finish-stage` only runs while
 * running with a non-null stage and moves to done/blocked preserving that stage; `await-approval` only runs
 * while running with a non-null stage and moves to awaiting-approval preserving that stage (manual handoff).
 */
export function applyIntent(intent: CardIntent, card: CardCursor): CardIntentResult {
  const from = copyCursor(card);
  if (intent.kind === "enter-stage") {
    if (!isStage(intent.stage)) {
      return { ok: false, intent, reason: "enter-stage needs a valid stage" };
    }
    if (card.state !== "running") {
      return { ok: false, intent, reason: `enter-stage is not allowed in state ${card.state}` };
    }
    return {
      ok: true,
      intent,
      from,
      to: { state: card.state, stage: intent.stage },
    };
  }
  if (intent.kind === "finish-stage") {
    if (intent.outcome !== "done" && intent.outcome !== "blocked") {
      return { ok: false, intent, reason: "finish-stage needs outcome done or blocked" };
    }
    if (card.state !== "running") {
      return { ok: false, intent, reason: `finish-stage is not allowed in state ${card.state}` };
    }
    if (card.stage === null) {
      return { ok: false, intent, reason: "finish-stage requires a stage in state running" };
    }
    return {
      ok: true,
      intent,
      from,
      to: { state: intent.outcome, stage: card.stage },
    };
  }
  if (intent.kind === "await-approval") {
    if (card.state !== "running") {
      return {
        ok: false,
        intent,
        reason: `await-approval is not allowed in state ${card.state}`,
      };
    }
    if (card.stage === null) {
      return {
        ok: false,
        intent,
        reason: "await-approval requires a stage in state running",
      };
    }
    return {
      ok: true,
      intent,
      from,
      to: { state: "awaiting-approval", stage: card.stage },
    };
  }
  const invalid = validate(intent);
  if (invalid !== null) return { ok: false, intent, reason: invalid };
  const stateError = commandStateError(intent, card.state);
  if (stateError !== null) return { ok: false, intent, reason: stateError };
  const next = commandTransition(intent, card.state);
  if (next === null) {
    return { ok: false, intent, reason: `${intent.kind} is not allowed in state ${card.state}` };
  }
  return {
    ok: true,
    intent,
    from,
    to: { state: next, stage: intent.kind === "discard" ? null : card.stage },
  };
}
