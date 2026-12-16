import { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import { StoreError } from "./errors.ts";
import { assertSchemaVersion, readSnapshot, type SnapshotHook } from "./snapshot.ts";
import type { CardColumn, CardRow } from "./store.ts";
import { DEFAULT_BUSY_TIMEOUT_MS } from "./store.ts";
import {
  ARTIFACT_ORDER,
  type ArtifactRecord,
  artifactOf,
  CARD_ORDER,
  type CardRecord,
  type CardView,
  cardOf,
  EXECUTION_ORDER,
  type ExecutionRecord,
  executionOf,
  groupByColumn,
  RECEIPT_ORDER,
  REQUEST_ORDER,
  type ReceiptRecord,
  type ReceiptView,
  type RequestRecord,
  receiptOf,
  requestOf,
  SCORE_ORDER,
  type ScoreRecord,
  SELECTION_ORDER,
  type SelectionRecord,
  scoreOf,
  selectionOf,
} from "./views.ts";

export interface ReaderOptions {
  /** How long a read waits for a writer before failing, in milliseconds. Defaults to the writer's value. */
  busyTimeoutMs?: number;
}

/**
 * A read-only connection to the store: no writer lock, no migration, no write of any kind.
 *
 * Every getter runs the schema check and its SELECTs in one read transaction, so a board or a card view is always a
 * single snapshot. The only pragma it sets is `busy_timeout`, which configures how long this connection waits.
 */
export class StoreReader {
  /** The busy timeout this connection was opened with; the pragma itself is not stored by SQLite. */
  readonly busyTimeoutMs: number;
  private readonly database: Database;
  private readonly hook: SnapshotHook | undefined;
  private closed = false;

  constructor(database: Database, busyTimeoutMs: number, hook?: SnapshotHook) {
    this.database = database;
    this.busyTimeoutMs = busyTimeoutMs;
    this.hook = hook;
  }

  /** The value SQLite reports for this connection's busy timeout; the pragma is not persisted in the file. */
  busyTimeoutPragma(): number {
    const row = this.database.query("pragma busy_timeout").get() as { timeout?: number } | null;
    return row?.timeout ?? 0;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.database.close();
  }

  board(): CardRow[] {
    return this.read(() => this.boardInside());
  }

  boardByColumn(): Record<CardColumn, CardRow[]> {
    return this.read(() => groupByColumn(this.boardInside()));
  }

  cardView(key: string): CardView | null {
    return this.read(() => this.cardViewInside(key));
  }

  receiptForExecution(executionId: string): ReceiptView | null {
    return this.read(() => this.receiptInside(executionId));
  }

  private read<T>(fn: () => T): T {
    if (this.closed) throw new StoreError("closed", "the store reader is closed");
    try {
      return readSnapshot(this.database, () => {
        assertSchemaVersion(this.database);
        this.hook?.();
        return fn();
      });
    } catch (error) {
      if (error instanceof StoreError) throw error;
      throw new StoreError("open", `the store could not be read (${causeOf(error)})`);
    }
  }

  private boardInside(): CardRow[] {
    const records = this.database.query(`select * from cards ${CARD_ORDER}`).all() as CardRecord[];
    return records.map(cardOf);
  }

  private cardViewInside(key: string): CardView | null {
    const cardRecord = this.database
      .query("select * from cards where key = ?")
      .get(key) as CardRecord | null;
    if (cardRecord === null) return null;
    const executions = (
      this.database
        .query(`select * from executions where card_key = ? ${EXECUTION_ORDER}`)
        .all(key) as ExecutionRecord[]
    ).map(executionOf);
    const artifacts = (
      this.database
        .query(`select * from artifacts where card_key = ? ${ARTIFACT_ORDER}`)
        .all(key) as ArtifactRecord[]
    ).map(artifactOf);
    const receipts = (
      this.database
        .query(`select * from receipts where card_key = ? ${RECEIPT_ORDER}`)
        .all(key) as ReceiptRecord[]
    ).map(receiptOf);
    const scores = (
      this.database
        .query(
          `select scores.* from scores join executions on executions.id = scores.execution_id where executions.card_key = ? ${SCORE_ORDER}`,
        )
        .all(key) as ScoreRecord[]
    ).map(scoreOf);
    const selections = (
      this.database
        .query(`select * from selections where card_key = ? ${SELECTION_ORDER}`)
        .all(key) as SelectionRecord[]
    ).map(selectionOf);
    const requests = (
      this.database
        .query(`select * from requests where card_key = ? ${REQUEST_ORDER}`)
        .all(key) as RequestRecord[]
    ).map(requestOf);
    return {
      card: cardOf(cardRecord),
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
      .get(executionId) as ReceiptRecord | null;
    return record === null ? null : receiptOf(record);
  }
}

/**
 * Open a read-only connection, or `null` when the database does not exist yet (the callers' `[]`/`null` today).
 * The file is never created and the schema is never migrated: an older or unknown schema is refused with a
 * `migration` error that says how to bring the file forward through a write path.
 */
export function openStoreReader(path: string, options: ReaderOptions = {}): StoreReader | null {
  return openReader(path, options, undefined);
}

/** Internal entry used by the test seam; not part of the reader's exported surface. */
export function openReader(
  path: string,
  options: ReaderOptions,
  hook: SnapshotHook | undefined,
): StoreReader | null {
  if (!existsSync(path)) return null;
  let database: Database;
  try {
    database = new Database(path, { readonly: true });
  } catch (error) {
    throw new StoreError("open", `the store could not be opened read-only (${causeOf(error)})`);
  }
  const busyTimeoutMs = busyTimeoutOf(options);
  try {
    database.exec(`pragma busy_timeout = ${busyTimeoutMs}`);
    assertSchemaVersion(database);
    return new StoreReader(database, busyTimeoutMs, hook);
  } catch (error) {
    database.close();
    throw error instanceof StoreError
      ? error
      : new StoreError("open", `the store could not be read (${causeOf(error)})`);
  }
}

export function busyTimeoutOf(options: ReaderOptions): number {
  const value = options.busyTimeoutMs;
  if (value === undefined) return DEFAULT_BUSY_TIMEOUT_MS;
  if (!Number.isInteger(value) || value < 0) {
    throw new StoreError("open", "busyTimeoutMs must be a non-negative integer");
  }
  return value;
}

function causeOf(error: unknown): string {
  return error instanceof Error ? error.message : "unknown error";
}
