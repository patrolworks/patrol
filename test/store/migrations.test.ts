import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  applyMigrations,
  currentVersion,
  MIGRATIONS,
  openStore,
  StoreError,
} from "../../packages/store/src/index.ts";

const V1_SQL = MIGRATIONS[0]?.sql ?? "";

interface V1Card {
  key: string;
  state?: string;
  column?: string;
  workflow?: string;
  generation?: number;
  createdAt?: number;
  updatedAt?: number;
}

function createV1(database: Database = new Database(":memory:")): Database {
  database.exec("pragma foreign_keys = on");
  database.exec(V1_SQL);
  database.exec(
    "create table schema_migrations (version integer primary key, name text not null, applied_at integer not null)",
  );
  database
    .query("insert into schema_migrations (version, name, applied_at) values (1, '0001_init', 1)")
    .run();
  return database;
}

function insertCard(database: Database, card: V1Card): void {
  database
    .query(
      `insert into cards (key, repo, title, description, column_name, state, workflow, generation, created_at, updated_at)
       values (?, 'patrol', ?, '', ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      card.key,
      `Card ${card.key}`,
      card.column ?? "backlog",
      card.state ?? "idle",
      card.workflow ?? "default",
      card.generation ?? 1,
      card.createdAt ?? 10,
      card.updatedAt ?? 20,
    );
}

function insertExecution(
  database: Database,
  cardKey: string,
  dispatchKey: string,
  status = "accepted",
): string {
  const id = `exec-${dispatchKey}`;
  database
    .query(
      `insert into executions (id, dispatch_key, card_key, slot, candidate, status, attempt, round, started_at, finished_at, reason)
       values (?, ?, ?, 'A', 'analyst', ?, 1, 1, 10, 20, '')`,
    )
    .run(id, dispatchKey, cardKey, status);
  return id;
}

function expectMigrationFailure(database: Database, expectCleanForeignKeyCheck = true): StoreError {
  let caught: unknown;
  try {
    applyMigrations(database, 100);
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(StoreError);
  const failure = caught as StoreError;
  expect(failure.code).toBe("migration");
  expect(currentVersion(database)).toBe(1);
  const rows = database.query("select version from schema_migrations order by version").all() as {
    version: number;
  }[];
  expect(rows).toEqual([{ version: 1 }]);
  const fk = database.query("pragma foreign_keys").get() as { foreign_keys: number };
  expect(fk.foreign_keys).toBe(1);
  if (expectCleanForeignKeyCheck) {
    expect(database.query("pragma foreign_key_check").all()).toEqual([]);
  }
  const schema = database
    .query("select sql from sqlite_master where type = 'table' and name = 'cards'")
    .get() as { sql: string };
  expect(schema.sql).toContain("state text not null default 'idle'");
  expect(schema.sql).not.toContain("stage");
  const leftover = database
    .query("select name from sqlite_master where type = 'table' and name = 'cards_new'")
    .all();
  expect(leftover).toEqual([]);
  return failure;
}

describe("migrations", () => {
  test("a fresh database applies 0001 and 0002 once and reopening does not reapply them", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-store-migrations-"));
    const path = join(directory, "patrol.db");
    try {
      expect(MIGRATIONS.map((migration) => migration.version)).toEqual([1, 2]);
      expect(MIGRATIONS.map((migration) => migration.name)).toEqual([
        "0001_init",
        "0002_card_state_stage",
      ]);
      const first = openStore(path);
      expect(first.schemaVersion).toBe(2);
      first.close();

      const second = openStore(path);
      expect(second.schemaVersion).toBe(2);
      second.close();

      const raw = new Database(path, { readonly: true });
      try {
        const rows = raw
          .query("select version, name from schema_migrations order by version")
          .all() as {
          version: number;
          name: string;
        }[];
        expect(rows).toEqual([
          { version: 1, name: "0001_init" },
          { version: 2, name: "0002_card_state_stage" },
        ]);
        const tables = (
          raw.query("select name from sqlite_master where type = 'table' order by name").all() as {
            name: string;
          }[]
        ).map((row) => row.name);
        for (const table of [
          "cards",
          "requests",
          "executions",
          "artifacts",
          "receipts",
          "scores",
          "selections",
          "outbox",
          "quotas",
          "problems",
        ]) {
          expect(tables).toContain(table);
        }
        expect(tables).not.toContain("cards_new");
        const indexes = (
          raw
            .query("select name from sqlite_master where type = 'index' and tbl_name = 'cards'")
            .all() as { name: string }[]
        ).map((row) => row.name);
        expect(indexes).toContain("cards_board_idx");
        const schema = raw
          .query("select sql from sqlite_master where type = 'table' and name = 'cards'")
          .get() as { sql: string };
        expect(schema.sql).toContain("check (state in (");
        expect(schema.sql).toContain("check (stage is null or stage in (");
        expect(schema.sql).toContain("check (column_name in (");
        expect(schema.sql).not.toContain("state text not null default 'idle'");
        expect(currentVersion(raw)).toBe(2);
      } finally {
        raw.close();
      }
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("the database runs in WAL mode with a busy timeout", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-store-wal-"));
    const path = join(directory, "patrol.db");
    try {
      const store = openStore(path, { busyTimeoutMs: 500 });
      store.close();
      const raw = new Database(path, { readonly: true });
      try {
        const mode = raw.query("pragma journal_mode").get() as { journal_mode: string };
        expect(mode.journal_mode).toBe("wal");
      } finally {
        raw.close();
      }
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("a v1 database with R1.5 child rows migrates to v2 preserving every child row", () => {
    const database = createV1();
    try {
      insertCard(database, { key: "C-1", state: "done", column: "done", updatedAt: 20 });
      const specId = insertExecution(database, "C-1", "C-1/1/spec/A/1");
      const reviewId = insertExecution(database, "C-1", "C-1/1/spec-review/A/1");
      database
        .query(
          `insert into artifacts (id, card_key, execution_id, kind, sha256, size, data, created_at)
           values ('artifact-1', 'C-1', ?, 'spec', ?, 4, ?, 30)`,
        )
        .run(specId, "a".repeat(64), new TextEncoder().encode("# spec"));
      database
        .query(
          `insert into receipts (id, execution_id, card_key, status, payload, created_at)
           values ('receipt-1', ?, 'C-1', 'succeeded', '{"kind":"producer"}', 31),
                  ('receipt-2', ?, 'C-1', 'scored', '{"kind":"reviewer"}', 32)`,
        )
        .run(specId, reviewId);
      database
        .query(
          `insert into scores (execution_id, category, score, evidence, created_at)
           values (?, 'clarity', 4, 'clear', 33), (?, 'scope', 3, 'small', 34)`,
        )
        .run(reviewId, reviewId);
      database
        .query(
          `insert into selections (id, card_key, round, winner_execution, reason, digests, created_at)
           values ('selection-1', 'C-1', 1, ?, 'winner A: eligible; total 93.8', '{"artifact":"x"}', 35)`,
        )
        .run(specId);
      database
        .query(
          `insert into requests (kind, card_key, payload, requested_at, outcome)
           values ('start', 'C-1', '{}', 36, 'done')`,
        )
        .run();
      database
        .query(
          `insert into outbox (operation_key, kind, payload, created_at)
           values ('C-1/outbox', 'comment', '{}', 37)`,
        )
        .run();
      database
        .query(
          `insert into problems (card_key, execution_id, kind, signature, summary, happened_at)
           values ('C-1', ?, 'review', 'sig', 'summary', 38)`,
        )
        .run(reviewId);

      applyMigrations(database, 100);

      expect(currentVersion(database)).toBe(2);
      const fk = database.query("pragma foreign_keys").get() as { foreign_keys: number };
      expect(fk.foreign_keys).toBe(1);
      expect(database.query("pragma foreign_key_check").all()).toEqual([]);
      const card = database.query("select * from cards where key = 'C-1'").get() as Record<
        string,
        unknown
      >;
      expect(card.column_name).toBe("done");
      expect(card.state).toBe("done");
      expect(card.stage).toBe("spec-review");
      expect(database.query("select count(*) as count from executions").get()).toEqual({
        count: 2,
      });
      expect(database.query("select count(*) as count from artifacts").get()).toEqual({ count: 1 });
      expect(database.query("select count(*) as count from receipts").get()).toEqual({ count: 2 });
      expect(database.query("select count(*) as count from scores").get()).toEqual({ count: 2 });
      const selections = database.query("select * from selections").all() as Array<
        Record<string, unknown>
      >;
      expect(selections).toHaveLength(1);
      expect(selections[0]?.winner_execution).toBe(specId);
      expect(selections[0]?.reason).toBe("winner A: eligible; total 93.8");
      expect(database.query("select count(*) as count from requests").get()).toEqual({ count: 1 });
      expect(database.query("select count(*) as count from outbox").get()).toEqual({ count: 1 });
      expect(database.query("select count(*) as count from problems").get()).toEqual({ count: 1 });
      const artifact = database.query("select sha256, data from artifacts").get() as {
        sha256: string;
        data: Uint8Array;
      };
      expect(artifact.sha256).toBe("a".repeat(64));
      expect(new TextDecoder().decode(artifact.data)).toBe("# spec");

      applyMigrations(database, 200);
      expect(currentVersion(database)).toBe(2);
      expect(database.query("select count(*) as count from cards").get()).toEqual({ count: 1 });
    } finally {
      database.close();
    }
  });

  test("opening a v1 database file migrates it to v2 and reopening stays v2", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-store-v1-file-"));
    const path = join(directory, "patrol.db");
    try {
      const raw = createV1(new Database(path, { create: true }));
      insertCard(raw, { key: "C-1", state: "done", column: "done" });
      insertExecution(raw, "C-1", "C-1/1/spec-review/A/1");
      raw.close();

      const migrated = openStore(path);
      try {
        expect(migrated.schemaVersion).toBe(2);
        const card = migrated.getCard("C-1");
        expect(card?.state).toBe("done");
        expect(card?.columnName).toBe("done");
        expect(card?.stage).toBe("spec-review");
      } finally {
        migrated.close();
      }
      const reopened = openStore(path);
      try {
        expect(reopened.schemaVersion).toBe(2);
        expect(reopened.getCard("C-1")?.stage).toBe("spec-review");
      } finally {
        reopened.close();
      }
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("idle states derive from the old column and canonical states keep their value and recalculated column", () => {
    const database = createV1();
    try {
      const cases: Array<{
        key: string;
        state: string;
        column: string;
        wantState: string;
        wantColumn: string;
      }> = [
        {
          key: "idle-backlog",
          state: "idle",
          column: "backlog",
          wantState: "backlog",
          wantColumn: "backlog",
        },
        {
          key: "idle-ready",
          state: "idle",
          column: "ready",
          wantState: "ready",
          wantColumn: "ready",
        },
        {
          key: "idle-running",
          state: "idle",
          column: "running",
          wantState: "running",
          wantColumn: "running",
        },
        {
          key: "idle-review",
          state: "idle",
          column: "review",
          wantState: "awaiting-approval",
          wantColumn: "review",
        },
        { key: "idle-done", state: "idle", column: "done", wantState: "done", wantColumn: "done" },
        {
          key: "idle-blocked",
          state: "idle",
          column: "blocked",
          wantState: "blocked",
          wantColumn: "blocked",
        },
        {
          key: "idle-discarded",
          state: "idle",
          column: "discarded",
          wantState: "discarded",
          wantColumn: "discarded",
        },
        {
          key: "stopped-blocked",
          state: "stopped",
          column: "blocked",
          wantState: "stopped",
          wantColumn: "blocked",
        },
        {
          key: "deploying-recalc",
          state: "deploying",
          column: "done",
          wantState: "deploying",
          wantColumn: "running",
        },
        {
          key: "awaiting-recalc",
          state: "awaiting-approval",
          column: "running",
          wantState: "awaiting-approval",
          wantColumn: "review",
        },
      ];
      for (const item of cases) insertCard(database, item);
      applyMigrations(database, 100);
      for (const item of cases) {
        const row = database
          .query("select state, column_name, stage from cards where key = ?")
          .get(item.key) as { state: string; column_name: string; stage: string | null };
        expect(row.state, item.key).toBe(item.wantState);
        expect(row.column_name, item.key).toBe(item.wantColumn);
        expect(row.stage, item.key).toBeNull();
      }
    } finally {
      database.close();
    }
  });

  test("stage comes from exact card executions counted from the right, never from the old column", () => {
    const database = createV1();
    try {
      insertCard(database, { key: "no-exec", state: "backlog", column: "backlog" });
      insertCard(database, { key: "stop-no-exec", state: "stopped", column: "blocked" });
      insertCard(database, { key: "spec-failed", state: "running", column: "running" });
      insertExecution(database, "spec-failed", "spec-failed/1/spec/A/1", "failed");
      insertCard(database, { key: "review-running", state: "running", column: "running" });
      insertExecution(database, "review-running", "review-running/1/spec/A/1");
      insertExecution(database, "review-running", "review-running/1/spec-review/A/1", "running");
      insertCard(database, { key: "done-review", state: "done", column: "done" });
      insertExecution(database, "done-review", "done-review/1/spec/A/1");
      insertExecution(database, "done-review", "done-review/1/spec-review/A/1", "cancelled");
      insertCard(database, { key: "blocked-review", state: "blocked", column: "blocked" });
      insertExecution(database, "blocked-review", "blocked-review/1/spec/A/1");
      insertExecution(database, "blocked-review", "blocked-review/1/spec-review/A/1", "failed");
      insertCard(database, { key: "blocked-pre", state: "blocked", column: "blocked" });
      insertExecution(database, "blocked-pre", "blocked-pre/1/spec/A/1");
      insertCard(database, { key: "done-no-exec", state: "done", column: "done" });
      insertCard(database, { key: "a/spec/b", state: "running", column: "running" });
      insertExecution(database, "a/spec/b", "a/spec/b/1/spec/A/1", "failed");
      insertCard(database, { key: "x/spec-review/y", state: "running", column: "running" });
      insertExecution(database, "x/spec-review/y", "x/spec-review/y/1/spec/A/1");
      insertCard(database, { key: "own", state: "running", column: "running" });
      insertExecution(database, "own", "own/1/spec/A/1");
      insertCard(database, { key: "other", state: "running", column: "running" });
      insertExecution(database, "other", "other/1/spec-review/A/1");

      applyMigrations(database, 100);

      const stages: Array<[string, string | null]> = [
        ["no-exec", null],
        ["stop-no-exec", null],
        ["spec-failed", "spec"],
        ["review-running", "spec-review"],
        ["done-review", "spec-review"],
        ["blocked-review", "spec-review"],
        ["blocked-pre", "spec"],
        ["done-no-exec", null],
        ["a/spec/b", "spec"],
        ["x/spec-review/y", "spec"],
        ["own", "spec"],
        ["other", "spec-review"],
      ];
      for (const [key, want] of stages) {
        const row = database.query("select stage from cards where key = ?").get(key) as {
          stage: string | null;
        };
        expect(row.stage, key).toBe(want);
      }
    } finally {
      database.close();
    }
  });

  test("unsupported v1 states fail the migration and roll back to v1", () => {
    for (const state of ["foo", "queued", "bogus"]) {
      const database = createV1();
      try {
        insertCard(database, { key: "C-BAD", state, column: "backlog" });
        insertCard(database, { key: "C-OK", state: "done", column: "done" });
        const failure = expectMigrationFailure(database);
        expect(failure.message).toContain("unsupported state");
        const row = database.query("select state from cards where key = 'C-BAD'").get() as {
          state: string;
        };
        expect(row.state).toBe(state);
        expect(database.query("select count(*) as count from cards").get()).toEqual({ count: 2 });
      } finally {
        database.close();
      }
    }
  });

  test("an invalid old column fails the migration and rolls back to v1", () => {
    const database = createV1();
    try {
      database.exec("pragma ignore_check_constraints = on");
      insertCard(database, { key: "C-BADCOL", state: "done", column: "bogus" });
      database.exec("pragma ignore_check_constraints = off");
      const failure = expectMigrationFailure(database);
      expect(failure.message).toContain("invalid column");
      const row = database.query("select column_name from cards where key = 'C-BADCOL'").get() as {
        column_name: string;
      };
      expect(row.column_name).toBe("bogus");
    } finally {
      database.close();
    }
  });

  test("an execution stage outside spec and spec-review fails the migration", () => {
    for (const dispatch of ["C-X/1/plan/A/1", "C-X/1/review/A/1", "short/key"]) {
      const database = createV1();
      try {
        insertCard(database, { key: "C-X", state: "running", column: "running" });
        insertExecution(database, "C-X", dispatch);
        const failure = expectMigrationFailure(database);
        expect(failure.message).toContain("unsupported stage");
      } finally {
        database.close();
      }
    }
  });

  test("foreign_key_check runs before commit: a broken child rolls back with StoreError migration", () => {
    const database = createV1();
    try {
      insertCard(database, { key: "C-OK", state: "done", column: "done" });
      database.exec("pragma foreign_keys = off");
      insertExecution(database, "C-MISSING", "C-MISSING/1/spec/A/1");
      database.exec("pragma foreign_keys = on");
      const failure = expectMigrationFailure(database, false);
      expect(failure.message).toContain("foreign_key_check");
      const row = database
        .query("select state, column_name from cards where key = 'C-OK'")
        .get() as {
        state: string;
        column_name: string;
      };
      expect(row).toEqual({ state: "done", column_name: "done" });
    } finally {
      database.close();
    }
  });
});
