/**
 * The one implementation of the read projections: `Store` and `StoreReader` both use these functions, so a board,
 * a card view or a receipt cannot differ depending on which connection produced it.
 */
import type { Stage } from "../../contracts/src/index.ts";
import type { CardColumn, CardRow, CardState, ExecutionStatus, SelectionRow } from "./store.ts";

export interface ExecutionView {
  id: string;
  dispatchKey: string;
  cardKey: string;
  slot: string;
  candidate: string;
  status: ExecutionStatus;
  attempt: number;
  round: number;
  startedAt: number;
  finishedAt: number | null;
  reason: string;
}

export interface ArtifactView {
  id: string;
  cardKey: string;
  executionId: string | null;
  kind: string;
  sha256: string;
  size: number;
  content: string;
  createdAt: number;
}

export interface ReceiptView {
  id: string;
  executionId: string;
  cardKey: string;
  status: string;
  payload: unknown;
  createdAt: number;
}

export interface ScoreView {
  id: number;
  executionId: string;
  category: string;
  score: number;
  evidence: string;
  createdAt: number;
}

export interface SelectionView extends Omit<SelectionRow, "digests"> {
  digests: unknown;
}

export interface RequestView {
  id: number;
  kind: string;
  cardKey: string | null;
  payload: unknown;
  requestedAt: number;
  claimedAt: number | null;
  handledAt: number | null;
  outcome: string | null;
}

export interface CardView {
  card: CardRow;
  executions: ExecutionView[];
  artifacts: ArtifactView[];
  receipts: ReceiptView[];
  scores: ScoreView[];
  selections: SelectionView[];
  requests: RequestView[];
}

/** Row shapes as SQLite returns them; they never leave this module. */
export interface CardRecord {
  key: string;
  repo: string;
  title: string;
  description: string;
  column_name: CardColumn;
  state: CardState;
  stage: Stage | null;
  workflow: string;
  generation: number;
  created_at: number;
  updated_at: number;
}

export interface ExecutionRecord {
  id: string;
  dispatch_key: string;
  card_key: string;
  slot: string;
  candidate: string;
  status: ExecutionStatus;
  attempt: number;
  round: number;
  started_at: number;
  finished_at: number | null;
  reason: string;
}

export interface ArtifactRecord {
  id: string;
  card_key: string;
  execution_id: string | null;
  kind: string;
  sha256: string;
  size: number;
  data: Uint8Array;
  created_at: number;
}

export interface ReceiptRecord {
  id: string;
  execution_id: string;
  card_key: string;
  status: string;
  payload: string;
  created_at: number;
}

export interface ScoreRecord {
  id: number;
  execution_id: string;
  category: string;
  score: number;
  evidence: string;
  created_at: number;
}

export interface SelectionRecord {
  id: string;
  card_key: string;
  round: number;
  winner_execution: string | null;
  reason: string;
  digests: string;
  created_at: number;
}

export interface RequestRecord {
  id: number;
  kind: string;
  card_key: string | null;
  payload: string;
  requested_at: number;
  claimed_at: number | null;
  handled_at: number | null;
  outcome: string | null;
}

export function cardOf(record: CardRecord): CardRow {
  return {
    key: record.key,
    repo: record.repo,
    title: record.title,
    description: record.description,
    columnName: record.column_name,
    state: record.state,
    stage: record.stage,
    workflow: record.workflow,
    generation: record.generation,
    createdAt: record.created_at,
    updatedAt: record.updated_at,
  };
}

export function executionOf(record: ExecutionRecord): ExecutionView {
  return {
    id: record.id,
    dispatchKey: record.dispatch_key,
    cardKey: record.card_key,
    slot: record.slot,
    candidate: record.candidate,
    status: record.status,
    attempt: record.attempt,
    round: record.round,
    startedAt: record.started_at,
    finishedAt: record.finished_at,
    reason: record.reason,
  };
}

export function artifactOf(record: ArtifactRecord): ArtifactView {
  return {
    id: record.id,
    cardKey: record.card_key,
    executionId: record.execution_id,
    kind: record.kind,
    sha256: record.sha256,
    size: record.size,
    content: new TextDecoder().decode(record.data),
    createdAt: record.created_at,
  };
}

export function receiptOf(record: ReceiptRecord): ReceiptView {
  return {
    id: record.id,
    executionId: record.execution_id,
    cardKey: record.card_key,
    status: record.status,
    payload: parseJsonOrNull(record.payload),
    createdAt: record.created_at,
  };
}

export function scoreOf(record: ScoreRecord): ScoreView {
  return {
    id: record.id,
    executionId: record.execution_id,
    category: record.category,
    score: record.score,
    evidence: record.evidence,
    createdAt: record.created_at,
  };
}

export function selectionOf(record: SelectionRecord): SelectionView {
  return {
    id: record.id,
    cardKey: record.card_key,
    round: record.round,
    winnerExecution: record.winner_execution,
    reason: record.reason,
    digests: parseJsonOrNull(record.digests),
    createdAt: record.created_at,
  };
}

export function requestOf(record: RequestRecord): RequestView {
  return {
    id: record.id,
    kind: record.kind,
    cardKey: record.card_key,
    payload: parseJsonOrNull(record.payload),
    requestedAt: record.requested_at,
    claimedAt: record.claimed_at,
    handledAt: record.handled_at,
    outcome: record.outcome,
  };
}

/** A payload or digest that does not parse is `null`, never an exception: the row is still readable. */
function parseJsonOrNull(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

export const CARD_ORDER = "order by cards.updated_at, cards.key";
export const EXECUTION_ORDER =
  "order by executions.started_at, executions.round, executions.attempt, executions.id";
export const ARTIFACT_ORDER = "order by artifacts.created_at, artifacts.id";
export const RECEIPT_ORDER = "order by receipts.created_at, receipts.id";
export const SCORE_ORDER = "order by scores.id";
export const SELECTION_ORDER = "order by selections.round, selections.created_at, selections.id";
export const REQUEST_ORDER = "order by requests.id";

export function emptyBoardByColumn(): Record<CardColumn, CardRow[]> {
  return { backlog: [], ready: [], running: [], review: [], done: [], blocked: [], discarded: [] };
}

/** A board grouped by column, derived from one board read so both see the same snapshot. */
export function groupByColumn(cards: readonly CardRow[]): Record<CardColumn, CardRow[]> {
  const columns = emptyBoardByColumn();
  for (const card of cards) columns[card.columnName].push(card);
  return columns;
}
