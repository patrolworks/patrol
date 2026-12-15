import type { Database } from "bun:sqlite";
import { StoreError } from "./errors.ts";
import { MIGRATIONS } from "./migrations.ts";

/**
 * The snapshot each read needs: the schema check and every SELECT of one getter run inside one read transaction,
 * so a writer committing half a change cannot be seen as a torn view (a selection pointing at an execution that
 * is not in the list, a `done` card without its selection). `BEGIN DEFERRED` fixes the snapshot on the first
 * SELECT, which is why the schema check is always the first query of the callback.
 */
export type SnapshotHook = () => void;

/** The schema this build expects, derived from the migrations that exist (never a literal version). */
export function expectedSchemaVersion(): number {
  const last = MIGRATIONS.at(-1);
  if (last === undefined)
    throw new StoreError("migration", "this build has no migrations to apply");
  return last.version;
}

export function schemaVersionOf(database: Database): number {
  let row: { version: number | null } | null;
  try {
    row = database.query("select max(version) as version from schema_migrations").get() as {
      version: number | null;
    } | null;
  } catch (error) {
    throw new StoreError(
      "migration",
      `the store has no readable schema_migrations table (${causeOf(error)}); it is not a Patrol store`,
    );
  }
  return row?.version ?? 0;
}

/** Fail closed with a message that says where the store is, where it should be and how to get there. */
export function assertSchemaVersion(database: Database): void {
  const expected = expectedSchemaVersion();
  const actual = schemaVersionOf(database);
  if (actual === expected) return;
  throw new StoreError(
    "migration",
    `the store is at schema v${actual} and this Patrol expects v${expected}; open it through a Patrol write path ` +
      "(for example `patrol add` or `patrol start`, which apply the pending migration) to read it",
  );
}

/** Run `fn` on a read snapshot. Already inside a transaction, read in it: a nested BEGIN would throw. */
export function readSnapshot<T>(database: Database, fn: () => T): T {
  if (database.inTransaction) return fn();
  try {
    database.exec("BEGIN DEFERRED");
  } catch (error) {
    throw new StoreError("open", `the read transaction could not be opened (${causeOf(error)})`);
  }
  try {
    const value = fn();
    database.exec("COMMIT");
    return value;
  } catch (error) {
    try {
      database.exec("ROLLBACK");
    } catch {
      // The transaction is already gone; the original failure is the one worth reporting.
    }
    throw error;
  }
}

function causeOf(error: unknown): string {
  return error instanceof Error ? error.message : "unknown error";
}
