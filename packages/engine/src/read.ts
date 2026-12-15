/** Read-only projections of the SQLite state used by the CLI (`board`, `show`, `status`). */

import { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Stage } from "../../contracts/src/index.ts";
import type {
  CardColumn,
  CardRow,
  CardState,
  ExecutionStatus,
  SelectionRow,
} from "../../store/src/index.ts";

export function stateDbPath(stateDir: string): string {
  return join(stateDir, "patrol.db");
}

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

export interface CardView {
  card: CardRow;
  executions: ExecutionView[];
  artifacts: ArtifactView[];
  receipts: ReceiptView[];
  scores: ScoreView[];
  selections: SelectionView[];
}

interface CardRecord {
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

interface ExecutionRecord {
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

interface ArtifactRecord {
  id: string;
  card_key: string;
  execution_id: string | null;
  kind: string;
  sha256: string;
  size: number;
  data: Uint8Array;
  created_at: number;
}

interface ReceiptRecord {
  id: string;
  execution_id: string;
  card_key: string;
  status: string;
  payload: string;
  created_at: number;
}

interface ScoreRecord {
  id: number;
  execution_id: string;
  category: string;
  score: number;
  evidence: string;
  created_at: number;
}

interface SelectionRecord {
  id: string;
  card_key: string;
  round: number;
  winner_execution: string | null;
  reason: string;
  digests: string;
  created_at: number;
}

function cardOf(record: CardRecord): CardRow {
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

function executionOf(record: ExecutionRecord): ExecutionView {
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

function artifactOf(record: ArtifactRecord): ArtifactView {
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

function receiptOf(record: ReceiptRecord): ReceiptView {
  return {
    id: record.id,
    executionId: record.execution_id,
    cardKey: record.card_key,
    status: record.status,
    payload: parseJson(record.payload),
    createdAt: record.created_at,
  };
}

function scoreOf(record: ScoreRecord): ScoreView {
  return {
    id: record.id,
    executionId: record.execution_id,
    category: record.category,
    score: record.score,
    evidence: record.evidence,
    createdAt: record.created_at,
  };
}

function selectionOf(record: SelectionRecord): SelectionView {
  return {
    id: record.id,
    cardKey: record.card_key,
    round: record.round,
    winnerExecution: record.winner_execution,
    reason: record.reason,
    digests: parseJson(record.digests),
    createdAt: record.created_at,
  };
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

function openReadable(dbPath: string): Database | null {
  if (!existsSync(dbPath)) return null;
  return new Database(dbPath, { readonly: true });
}

export function readBoard(dbPath: string): CardRow[] {
  const database = openReadable(dbPath);
  if (database === null) return [];
  try {
    const records = database
      .query("select * from cards order by updated_at, key")
      .all() as CardRecord[];
    return records.map(cardOf);
  } finally {
    database.close();
  }
}

export function readBoardByColumn(dbPath: string): Record<CardColumn, CardRow[]> {
  const columns: Record<CardColumn, CardRow[]> = {
    backlog: [],
    ready: [],
    running: [],
    review: [],
    done: [],
    blocked: [],
    discarded: [],
  };
  for (const card of readBoard(dbPath)) columns[card.columnName].push(card);
  return columns;
}

export function readCardView(dbPath: string, key: string): CardView | null {
  const database = openReadable(dbPath);
  if (database === null) return null;
  try {
    const cardRecord = database
      .query("select * from cards where key = ?")
      .get(key) as CardRecord | null;
    if (cardRecord === null) return null;
    const executions = (
      database
        .query(
          "select * from executions where card_key = ? order by started_at, round, attempt, id",
        )
        .all(key) as ExecutionRecord[]
    ).map(executionOf);
    const artifacts = (
      database
        .query("select * from artifacts where card_key = ? order by created_at, id")
        .all(key) as ArtifactRecord[]
    ).map(artifactOf);
    const receipts = (
      database
        .query("select * from receipts where card_key = ? order by created_at, id")
        .all(key) as ReceiptRecord[]
    ).map(receiptOf);
    const scores = (
      database
        .query(
          `select scores.* from scores
           join executions on executions.id = scores.execution_id
           where executions.card_key = ?
           order by scores.id`,
        )
        .all(key) as ScoreRecord[]
    ).map(scoreOf);
    const selections = (
      database
        .query("select * from selections where card_key = ? order by round, created_at, id")
        .all(key) as SelectionRecord[]
    ).map(selectionOf);
    return {
      card: cardOf(cardRecord),
      executions,
      artifacts,
      receipts,
      scores,
      selections,
    };
  } finally {
    database.close();
  }
}

export function readReceiptForExecution(dbPath: string, executionId: string): ReceiptView | null {
  const database = openReadable(dbPath);
  if (database === null) return null;
  try {
    const record = database
      .query("select * from receipts where execution_id = ?")
      .get(executionId) as ReceiptRecord | null;
    return record === null ? null : receiptOf(record);
  } finally {
    database.close();
  }
}
