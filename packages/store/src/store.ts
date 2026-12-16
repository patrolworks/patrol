import { Database } from "bun:sqlite";
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { Stage } from "../../contracts/src/index.ts";
import {
  CARD_COLUMNS,
  type CardColumn,
  type CardCursor,
  type CardState,
  columnOf,
  validateCardCursor,
} from "../../kernel/src/commands.ts";
import { StoreError } from "./errors.ts";
import { acquireWriterLock } from "./lock.ts";
import { applyMigrations, currentVersion } from "./migrations.ts";
import { readSnapshot } from "./snapshot.ts";
import {
  ARTIFACT_ORDER,
  CARD_ORDER,
  type CardView,
  EXECUTION_ORDER,
  groupByColumn,
  RECEIPT_ORDER,
  REQUEST_ORDER,
  type ReceiptView,
  receiptOf,
  SCORE_ORDER,
  SELECTION_ORDER,
  type ArtifactRecord as ViewArtifactRecord,
  type CardRecord as ViewCardRecord,
  type ExecutionRecord as ViewExecutionRecord,
  type ReceiptRecord as ViewReceiptRecord,
  type RequestRecord as ViewRequestRecord,
  type ScoreRecord as ViewScoreRecord,
  type SelectionRecord as ViewSelectionRecord,
  artifactOf as viewArtifactOf,
  cardOf as viewCardOf,
  executionOf as viewExecutionOf,
  requestOf as viewRequestOf,
  scoreOf as viewScoreOf,
  selectionOf as viewSelectionOf,
} from "./views.ts";

export { CARD_COLUMNS, type CardColumn, type CardCursor, type CardState };

/** How long both connections wait for a lock before failing. The writer and the reader share this value. */
export const DEFAULT_BUSY_TIMEOUT_MS = 2000;

export const EXECUTION_STATUSES = ["running", "accepted", "failed", "cancelled"] as const;
export type ExecutionStatus = (typeof EXECUTION_STATUSES)[number];

export interface OpenOptions {
  /** Injected clock, in milliseconds; tests pass a fixed one to keep rows comparable. */
  now?: () => number;
  busyTimeoutMs?: number;
}

export interface CardRow {
  key: string;
  repo: string;
  title: string;
  description: string;
  columnName: CardColumn;
  state: CardState;
  stage: Stage | null;
  workflow: string;
  generation: number;
  createdAt: number;
  updatedAt: number;
}

export interface CardInput {
  key: string;
  repo: string;
  title: string;
  description?: string;
  workflow?: string;
}

export interface RequestRow {
  id: number;
  kind: string;
  cardKey: string | null;
  payload: string;
  requestedAt: number;
  claimedAt: number | null;
  handledAt: number | null;
  outcome: string | null;
}

export interface ExecutionRow {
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

export interface ArtifactRow {
  id: string;
  cardKey: string;
  executionId: string | null;
  kind: string;
  sha256: string;
  size: number;
  data: Uint8Array;
  createdAt: number;
}

export interface QuotaRow {
  harness: string;
  expiresAt: number;
  reason: string;
  seenAt: number;
}

interface QuotaRecord {
  harness: string;
  expires_at: number;
  reason: string;
  seen_at: number;
}

export interface ProblemRowForCard {
  cardKey: string | null;
  executionId: string | null;
  kind: string;
  signature: string;
  summary: string;
  happenedAt: number;
}

export interface OutboxRow {
  id: number;
  operationKey: string;
  kind: string;
  payload: string;
  state: "pending" | "done";
  createdAt: number;
  attempts: number;
  doneAt: number | null;
}

export interface SelectionRow {
  id: string;
  cardKey: string;
  round: number;
  winnerExecution: string | null;
  reason: string;
  digests: string;
  createdAt: number;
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

interface RequestRecord {
  id: number;
  kind: string;
  card_key: string | null;
  payload: string;
  requested_at: number;
  claimed_at: number | null;
  handled_at: number | null;
  outcome: string | null;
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

interface OutboxRecord {
  id: number;
  operation_key: string;
  kind: string;
  payload: string;
  state: "pending" | "done";
  created_at: number;
  attempts: number;
  done_at: number | null;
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

function executionOf(record: ExecutionRecord): ExecutionRow {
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

function requestOf(record: RequestRecord): RequestRow {
  return {
    id: record.id,
    kind: record.kind,
    cardKey: record.card_key,
    payload: record.payload,
    requestedAt: record.requested_at,
    claimedAt: record.claimed_at,
    handledAt: record.handled_at,
    outcome: record.outcome,
  };
}

function artifactOf(record: ArtifactRecord): ArtifactRow {
  return {
    id: record.id,
    cardKey: record.card_key,
    executionId: record.execution_id,
    kind: record.kind,
    sha256: record.sha256,
    size: record.size,
    data: record.data,
    createdAt: record.created_at,
  };
}

function quotaRowOf(record: QuotaRecord): QuotaRow {
  return {
    harness: record.harness,
    expiresAt: record.expires_at,
    reason: record.reason,
    seenAt: record.seen_at,
  };
}

function outboxOf(record: OutboxRecord): OutboxRow {
  return {
    id: record.id,
    operationKey: record.operation_key,
    kind: record.kind,
    payload: record.payload,
    state: record.state,
    createdAt: record.created_at,
    attempts: record.attempts,
    doneAt: record.done_at,
  };
}

function selectionOf(record: SelectionRecord): SelectionRow {
  return {
    id: record.id,
    cardKey: record.card_key,
    round: record.round,
    winnerExecution: record.winner_execution,
    reason: record.reason,
    digests: record.digests,
    createdAt: record.created_at,
  };
}

/** A constraint the schema refuses is a caller error with a stable code, never a raw SQLite message. */
function asStoreError(error: unknown, label: string): never {
  const message = error instanceof Error ? error.message : "";
  if (message.includes("artifacts are immutable")) {
    throw new StoreError("immutable", "artifacts cannot be changed after they are written");
  }
  if (error instanceof StoreError) throw error;
  if (
    /UNIQUE constraint failed|FOREIGN KEY constraint failed|CHECK constraint failed/i.test(message)
  ) {
    throw new StoreError("constraint", label);
  }
  throw new StoreError("open", label);
}

function digest(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * The Patrol store: one SQLite file in WAL mode, one writer at a time, migrations applied on open.
 *
 * Two levels of atomicity, and the difference matters:
 *
 * - each public write is a **single statement**, which SQLite commits on its own (autocommit); the schema's
 *   constraints make that statement all-or-nothing, so `putCard`, `claimRequest`, `enqueueOutbox` and the rest are
 *   atomic without a transaction around them;
 * - `transaction(fn)` is for work that needs **more than one statement** to be one unit. It opens `BEGIN IMMEDIATE`,
 *   taking the write lock up front so a second connection cannot slip a read-modify-write between our statements.
 *
 * The writer lock next to the file keeps a second process out; `BEGIN IMMEDIATE` covers another connection inside
 * this process. The invariants live in the schema (unique dispatch key, one running execution per slot, immutable
 * artifacts, idempotent outbox) and the API is the thin layer the engine and the CLI use.
 */
export class Store {
  /** The busy timeout this connection was opened with; the pragma itself is not stored by SQLite. */
  readonly busyTimeoutMs: number;
  private readonly database: Database;
  private readonly releaseLock: () => void;
  private readonly clock: () => number;
  private closed = false;

  private constructor(
    database: Database,
    releaseLock: () => void,
    clock: () => number,
    busyTimeoutMs: number,
  ) {
    this.database = database;
    this.releaseLock = releaseLock;
    this.clock = clock;
    this.busyTimeoutMs = busyTimeoutMs;
  }

  static open(path: string, options: OpenOptions = {}): Store {
    const clock = options.now ?? (() => Date.now());
    const busyTimeoutMs = options.busyTimeoutMs ?? DEFAULT_BUSY_TIMEOUT_MS;
    if (path === ":memory:") {
      const database = new Database(path, { create: true });
      const store = new Store(database, () => undefined, clock, busyTimeoutMs);
      store.prepare(busyTimeoutMs);
      return store;
    }
    mkdirSync(dirname(path), { recursive: true });
    const release = acquireWriterLock(path);
    let database: Database;
    try {
      database = new Database(path, { create: true });
    } catch (error) {
      release();
      asStoreError(error, "the store database could not be opened");
    }
    const store = new Store(database as Database, release, clock, busyTimeoutMs);
    store.prepare(busyTimeoutMs);
    return store;
  }

  private prepare(busyTimeoutMs: number): void {
    try {
      this.database.exec("pragma journal_mode = wal");
      this.database.exec(`pragma busy_timeout = ${busyTimeoutMs}`);
      this.database.exec("pragma foreign_keys = on");
      applyMigrations(this.database, this.clock());
    } catch (error) {
      this.database.close();
      this.releaseLock();
      asStoreError(error, "the store database could not be prepared");
    }
  }

  get schemaVersion(): number {
    return currentVersion(this.database);
  }

  now(): number {
    return this.clock();
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.database.close();
    this.releaseLock();
  }

  /**
   * One `BEGIN IMMEDIATE` transaction: the whole callback is one unit of work, or nothing happened, and the write
   * lock is held from the first statement so another connection cannot interleave with it.
   */
  transaction<T>(fn: () => T): T {
    this.assertOpen();
    try {
      return this.database.transaction(fn).immediate();
    } catch (error) {
      asStoreError(error, "the transaction failed");
    }
  }

  private assertOpen(): void {
    if (this.closed) throw new StoreError("closed", "the store is closed");
  }

  putCard(input: CardInput): CardRow {
    this.assertOpen();
    const now = this.clock();
    const column = columnOf("backlog");
    try {
      this.database
        .query(
          `insert into cards (key, repo, title, description, column_name, state, stage, workflow, created_at, updated_at)
           values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           on conflict (key) do update set
             repo = excluded.repo,
             title = excluded.title,
             description = excluded.description,
             workflow = excluded.workflow,
             updated_at = excluded.updated_at`,
        )
        .run(
          input.key,
          input.repo,
          input.title,
          input.description ?? "",
          column,
          "backlog",
          null,
          input.workflow ?? "default",
          now,
          now,
        );
    } catch (error) {
      asStoreError(error, "the card could not be written");
    }
    const card = this.getCard(input.key);
    if (card === null) throw new StoreError("open", "the card disappeared after it was written");
    return card;
  }

  /** Idempotent by card key: an existing card is returned untouched (reopen after a restart). */
  ensureCard(input: CardInput): CardRow {
    const existing = this.getCard(input.key);
    if (existing !== null) return existing;
    return this.putCard(input);
  }

  getCard(key: string): CardRow | null {
    this.assertOpen();
    const record = this.database
      .query("select * from cards where key = ?")
      .get(key) as CardRecord | null;
    return record === null ? null : cardOf(record);
  }

  listBoard(column?: CardColumn): CardRow[] {
    this.assertOpen();
    const records = (
      column === undefined
        ? this.database.query("select * from cards order by updated_at, key").all()
        : this.database
            .query("select * from cards where column_name = ? order by updated_at, key")
            .all(column)
    ) as CardRecord[];
    return records.map(cardOf);
  }

  /**
   * The read projections below are the same functions the read-only connection uses. Called inside an open
   * transaction they read that snapshot; called outside one they open their own read transaction, so a board or a
   * card view is never torn.
   */
  board(): CardRow[] {
    this.assertOpen();
    return readSnapshot(this.database, () => this.boardInside());
  }

  boardByColumn(): Record<CardColumn, CardRow[]> {
    this.assertOpen();
    return readSnapshot(this.database, () => groupByColumn(this.boardInside()));
  }

  cardView(key: string): CardView | null {
    this.assertOpen();
    return readSnapshot(this.database, () => this.cardViewInside(key));
  }

  receiptForExecution(executionId: string): ReceiptView | null {
    this.assertOpen();
    return readSnapshot(this.database, () => this.receiptInside(executionId));
  }

  private boardInside(): CardRow[] {
    const records = this.database
      .query(`select * from cards ${CARD_ORDER}`)
      .all() as ViewCardRecord[];
    return records.map(viewCardOf);
  }

  private cardViewInside(key: string): CardView | null {
    const cardRecord = this.database
      .query("select * from cards where key = ?")
      .get(key) as ViewCardRecord | null;
    if (cardRecord === null) return null;
    const executions = (
      this.database
        .query(`select * from executions where card_key = ? ${EXECUTION_ORDER}`)
        .all(key) as ViewExecutionRecord[]
    ).map(viewExecutionOf);
    const artifacts = (
      this.database
        .query(`select * from artifacts where card_key = ? ${ARTIFACT_ORDER}`)
        .all(key) as ViewArtifactRecord[]
    ).map(viewArtifactOf);
    const receipts = (
      this.database
        .query(`select * from receipts where card_key = ? ${RECEIPT_ORDER}`)
        .all(key) as ViewReceiptRecord[]
    ).map(receiptOf);
    const scores = (
      this.database
        .query(
          `select scores.* from scores join executions on executions.id = scores.execution_id where executions.card_key = ? ${SCORE_ORDER}`,
        )
        .all(key) as ViewScoreRecord[]
    ).map(viewScoreOf);
    const selections = (
      this.database
        .query(`select * from selections where card_key = ? ${SELECTION_ORDER}`)
        .all(key) as ViewSelectionRecord[]
    ).map(viewSelectionOf);
    const requests = (
      this.database
        .query(`select * from requests where card_key = ? ${REQUEST_ORDER}`)
        .all(key) as ViewRequestRecord[]
    ).map(viewRequestOf);
    return {
      card: viewCardOf(cardRecord),
      executions,
      artifacts,
      receipts,
      scores,
      selections,
      requests,
    };
  }

  private receiptInside(executionId: string): ReceiptView | null {
    const record = this.database
      .query("select * from receipts where execution_id = ?")
      .get(executionId) as ViewReceiptRecord | null;
    return record === null ? null : receiptOf(record);
  }

  transitionCard(key: string, cursor: CardCursor): CardRow {
    this.assertOpen();
    const invalid = validateCardCursor(cursor);
    if (invalid !== null) throw new StoreError("constraint", invalid);
    const column = columnOf(cursor.state);
    try {
      this.database
        .query(
          "update cards set state = ?, stage = ?, column_name = ?, updated_at = ? where key = ?",
        )
        .run(cursor.state, cursor.stage, column, this.clock(), key);
    } catch (error) {
      asStoreError(error, "the card could not be transitioned");
    }
    const card = this.getCard(key);
    if (card === null) throw new StoreError("constraint", "the card does not exist");
    return card;
  }

  enqueueRequest(kind: string, cardKey: string | null, payload: unknown = {}): number {
    this.assertOpen();
    const result = this.database
      .query("insert into requests (kind, card_key, payload, requested_at) values (?, ?, ?, ?)")
      .run(kind, cardKey, JSON.stringify(payload), this.clock());
    return Number(result.lastInsertRowid);
  }

  /** Atomic claim: the row is taken and returned in one statement, so a second claimer sees nothing. */
  claimRequest(kind: string): RequestRow | null {
    this.assertOpen();
    const record = this.database
      .query(
        `update requests set claimed_at = ?, outcome = 'claimed'
         where id = (select id from requests where kind = ? and claimed_at is null order by id limit 1)
         returning *`,
      )
      .get(this.clock(), kind) as RequestRecord | null;
    return record === null ? null : requestOf(record);
  }

  completeRequest(id: number, outcome: string): void {
    this.assertOpen();
    this.database
      .query(
        "update requests set handled_at = ?, outcome = ? where id = ? and claimed_at is not null",
      )
      .run(this.clock(), outcome, id);
  }

  /** Claimed rows without a handled outcome; a crashed consumer left them behind. */
  unhandledClaimedRequests(kind: string): RequestRow[] {
    this.assertOpen();
    const records = this.database
      .query(
        "select * from requests where kind = ? and claimed_at is not null and handled_at is null order by id",
      )
      .all(kind) as RequestRecord[];
    return records.map(requestOf);
  }

  openRequestCount(kind: string): number {
    this.assertOpen();
    const row = this.database
      .query("select count(*) as count from requests where kind = ? and claimed_at is null")
      .get(kind) as { count: number };
    return row.count;
  }

  startExecution(input: {
    cardKey: string;
    dispatchKey: string;
    slot: string;
    candidate: string;
    attempt?: number;
    round?: number;
  }): ExecutionRow {
    this.assertOpen();
    const id = randomUUID();
    try {
      this.database
        .query(
          `insert into executions (id, dispatch_key, card_key, slot, candidate, attempt, round, started_at)
           values (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          input.dispatchKey,
          input.cardKey,
          input.slot,
          input.candidate,
          input.attempt ?? 1,
          input.round ?? 1,
          this.clock(),
        );
    } catch (error) {
      asStoreError(error, "the dispatch key or the slot is already taken");
    }
    const record = this.database
      .query("select * from executions where id = ?")
      .get(id) as ExecutionRecord | null;
    if (record === null)
      throw new StoreError("open", "the execution disappeared after it was written");
    return executionOf(record);
  }

  finishExecution(id: string, status: ExecutionStatus, reason = ""): void {
    this.assertOpen();
    if (status === "running")
      throw new StoreError("constraint", "an execution cannot finish as running");
    this.database
      .query("update executions set status = ?, reason = ?, finished_at = ? where id = ?")
      .run(status, reason, this.clock(), id);
  }

  executionByDispatchKey(dispatchKey: string): ExecutionRow | null {
    this.assertOpen();
    const record = this.database
      .query("select * from executions where dispatch_key = ?")
      .get(dispatchKey) as ExecutionRecord | null;
    return record === null ? null : executionOf(record);
  }

  activeExecution(slot: string): ExecutionRow | null {
    this.assertOpen();
    const record = this.database
      .query("select * from executions where slot = ? and status = 'running'")
      .get(slot) as ExecutionRecord | null;
    return record === null ? null : executionOf(record);
  }

  /** The next card to dispatch: ready, with no running execution and no open request of its own. */
  nextDispatch(): CardRow | null {
    this.assertOpen();
    const record = this.database
      .query(
        `select cards.* from cards
         where cards.column_name = 'ready'
           and not exists (select 1 from executions where executions.card_key = cards.key and executions.status = 'running')
         order by cards.updated_at, cards.key
         limit 1`,
      )
      .get() as CardRecord | null;
    return record === null ? null : cardOf(record);
  }

  putArtifact(input: {
    cardKey: string;
    kind: string;
    data: Uint8Array;
    executionId?: string | null;
    sha256?: string;
  }): ArtifactRow {
    this.assertOpen();
    const id = randomUUID();
    try {
      this.database
        .query(
          `insert into artifacts (id, card_key, execution_id, kind, sha256, size, data, created_at)
           values (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          input.cardKey,
          input.executionId ?? null,
          input.kind,
          input.sha256 ?? digest(input.data),
          input.data.length,
          input.data,
          this.clock(),
        );
    } catch (error) {
      asStoreError(error, "the artifact could not be written");
    }
    const record = this.database
      .query("select * from artifacts where id = ?")
      .get(id) as ArtifactRecord | null;
    if (record === null)
      throw new StoreError("open", "the artifact disappeared after it was written");
    return artifactOf(record);
  }

  getArtifact(id: string): ArtifactRow | null {
    this.assertOpen();
    const record = this.database
      .query("select * from artifacts where id = ?")
      .get(id) as ArtifactRecord | null;
    return record === null ? null : artifactOf(record);
  }

  putReceipt(input: {
    executionId: string;
    cardKey: string;
    status: string;
    payload: unknown;
  }): string {
    this.assertOpen();
    const id = randomUUID();
    try {
      this.database
        .query(
          "insert into receipts (id, execution_id, card_key, status, payload, created_at) values (?, ?, ?, ?, ?, ?)",
        )
        .run(
          id,
          input.executionId,
          input.cardKey,
          input.status,
          JSON.stringify(input.payload),
          this.clock(),
        );
    } catch (error) {
      asStoreError(error, "the receipt could not be written");
    }
    return id;
  }

  putScore(input: {
    executionId: string;
    category: string;
    score: number;
    evidence: string;
  }): void {
    this.assertOpen();
    try {
      this.database
        .query(
          "insert into scores (execution_id, category, score, evidence, created_at) values (?, ?, ?, ?, ?)",
        )
        .run(input.executionId, input.category, input.score, input.evidence, this.clock());
    } catch (error) {
      asStoreError(error, "the score could not be written");
    }
  }

  recordSelection(input: {
    cardKey: string;
    round: number;
    winnerExecution: string | null;
    reason: string;
    digests?: unknown;
  }): SelectionRow {
    this.assertOpen();
    const id = randomUUID();
    try {
      this.database
        .query(
          "insert into selections (id, card_key, round, winner_execution, reason, digests, created_at) values (?, ?, ?, ?, ?, ?, ?)",
        )
        .run(
          id,
          input.cardKey,
          input.round,
          input.winnerExecution,
          input.reason,
          JSON.stringify(input.digests ?? {}),
          this.clock(),
        );
    } catch (error) {
      asStoreError(error, "the selection could not be written");
    }
    const record = this.database
      .query("select * from selections where id = ?")
      .get(id) as SelectionRecord | null;
    if (record === null)
      throw new StoreError("open", "the selection disappeared after it was written");
    return selectionOf(record);
  }

  /** Idempotent enqueue: the operation key is the identity, so a retry adds nothing. */
  enqueueOutbox(operationKey: string, kind: string, payload: unknown): boolean {
    this.assertOpen();
    const result = this.database
      .query(
        `insert into outbox (operation_key, kind, payload, created_at) values (?, ?, ?, ?)
         on conflict (operation_key) do nothing`,
      )
      .run(operationKey, kind, JSON.stringify(payload), this.clock());
    return result.changes === 1;
  }

  pendingOutbox(limit = 100): OutboxRow[] {
    this.assertOpen();
    const records = this.database
      .query("select * from outbox where state = 'pending' order by created_at, id limit ?")
      .all(limit) as OutboxRecord[];
    return records.map(outboxOf);
  }

  markOutboxDone(operationKey: string): void {
    this.assertOpen();
    this.database
      .query(
        "update outbox set state = 'done', done_at = ?, attempts = attempts + 1 where operation_key = ?",
      )
      .run(this.clock(), operationKey);
  }

  /**
   * Record a hold. It is monotonic: the new expiry only ever moves later, so a second failure cannot shorten a
   * hold someone else already recorded; the reason and `seen_at` always come from this write.
   */
  setQuota(harness: string, expiresAt: number, reason: string): void {
    this.assertOpen();
    this.database
      .query(
        `insert into quotas (harness, expires_at, reason, seen_at) values (?, ?, ?, ?)
         on conflict (harness) do update set
           expires_at = max(quotas.expires_at, excluded.expires_at),
           reason = excluded.reason,
           seen_at = excluded.seen_at`,
      )
      .run(harness, expiresAt, reason, this.clock());
  }

  quotaFor(harness: string): QuotaRow | null {
    this.assertOpen();
    const row = this.database
      .query("select harness, expires_at, reason, seen_at from quotas where harness = ?")
      .get(harness) as QuotaRecord | null;
    return row === null ? null : quotaRowOf(row);
  }

  listQuotas(): QuotaRow[] {
    this.assertOpen();
    const records = this.database
      .query("select harness, expires_at, reason, seen_at from quotas order by harness")
      .all() as QuotaRecord[];
    return records.map(quotaRowOf);
  }

  recordProblem(input: {
    kind: string;
    signature: string;
    summary: string;
    cardKey?: string | null;
    executionId?: string | null;
  }): void {
    this.assertOpen();
    this.database
      .query(
        "insert into problems (card_key, execution_id, kind, signature, summary, happened_at) values (?, ?, ?, ?, ?, ?)",
      )
      .run(
        input.cardKey ?? null,
        input.executionId ?? null,
        input.kind,
        input.signature,
        input.summary,
        this.clock(),
      );
  }

  /**
   * Record a problem at most once per identity. With an execution the identity is `(execution, kind, signature)`,
   * so a replay adds nothing and two different slots stay distinct; without one (a card-level skip) the identity is
   * `(card, kind, summary)`, where the caller puts the canonical generation/round/slot in the summary.
   */
  recordProblemOnce(input: {
    kind: string;
    signature: string;
    summary: string;
    cardKey?: string | null;
    executionId?: string | null;
  }): boolean {
    this.assertOpen();
    const cardKey = input.cardKey ?? null;
    const executionId = input.executionId ?? null;
    const existing =
      executionId !== null
        ? this.database
            .query(
              "select id from problems where execution_id = ? and kind = ? and signature = ? limit 1",
            )
            .get(executionId, input.kind, input.signature)
        : this.database
            .query(
              "select id from problems where card_key = ? and kind = ? and summary = ? and execution_id is null limit 1",
            )
            .get(cardKey, input.kind, input.summary);
    if (existing !== null) return false;
    this.database
      .query(
        "insert into problems (card_key, execution_id, kind, signature, summary, happened_at) values (?, ?, ?, ?, ?, ?)",
      )
      .run(cardKey, executionId, input.kind, input.signature, input.summary, this.clock());
    return true;
  }

  problemsForCard(cardKey: string): ProblemRowForCard[] {
    this.assertOpen();
    const records = this.database
      .query(
        "select card_key, execution_id, kind, signature, summary, happened_at from problems where card_key = ? order by happened_at, id",
      )
      .all(cardKey) as {
      card_key: string | null;
      execution_id: string | null;
      kind: string;
      signature: string;
      summary: string;
      happened_at: number;
    }[];
    return records.map((record) => ({
      cardKey: record.card_key,
      executionId: record.execution_id,
      kind: record.kind,
      signature: record.signature,
      summary: record.summary,
      happenedAt: record.happened_at,
    }));
  }

  problemCount(signature: string): number {
    this.assertOpen();
    const row = this.database
      .query("select count(*) as count from problems where signature = ?")
      .get(signature) as { count: number };
    return row.count;
  }
}

export function openStore(path: string, options: OpenOptions = {}): Store {
  return Store.open(path, options);
}
