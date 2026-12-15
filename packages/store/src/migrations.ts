import type { Database } from "bun:sqlite";
import { StoreError } from "./errors.ts";
import init from "./migrations/0001_init.sql" with { type: "text" };

export interface Migration {
  version: number;
  name: string;
  sql: string;
}

/** Numbered, ordered and applied once. Adding one is a new file plus a new entry here. */
export const MIGRATIONS: readonly Migration[] = [{ version: 1, name: "0001_init", sql: init }];

export function applyMigrations(database: Database, now: number): void {
  database.exec(
    "create table if not exists schema_migrations (version integer primary key, name text not null, applied_at integer not null)",
  );
  const applied = new Set(
    (database.query("select version from schema_migrations").all() as { version: number }[]).map(
      (row) => row.version,
    ),
  );
  for (const migration of MIGRATIONS) {
    if (applied.has(migration.version)) continue;
    const run = database.transaction(() => {
      database.exec(migration.sql);
      database
        .query("insert into schema_migrations (version, name, applied_at) values (?, ?, ?)")
        .run(migration.version, migration.name, now);
    });
    try {
      run.immediate();
    } catch (error) {
      const reason = error instanceof Error ? error.message : "migration failed";
      throw new StoreError("migration", `migration ${migration.name} failed: ${reason}`);
    }
  }
}

export function currentVersion(database: Database): number {
  const row = database.query("select max(version) as version from schema_migrations").get() as {
    version: number | null;
  } | null;
  return row?.version ?? 0;
}
