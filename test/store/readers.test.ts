import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEFAULT_BUSY_TIMEOUT_MS,
  expectedSchemaVersion,
  MIGRATIONS,
  openStore,
  openStoreReader,
  StoreError,
} from "../../packages/store/src/index.ts";
import { openStoreReaderWithHook } from "../../packages/store/src/testing.ts";
import { tempStore } from "./helpers.ts";

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof StoreError ? error.code : "other";
  }
  return "none";
}

describe("store reader", () => {
  test("the expected schema comes from the migrations that exist", () => {
    const version = MIGRATIONS.at(-1)?.version ?? -1;
    expect(version).toBeGreaterThan(0);
    expect(expectedSchemaVersion()).toBe(version);
    expect(expectedSchemaVersion()).toBe(
      Math.max(...MIGRATIONS.map((migration) => migration.version)),
    );
  });

  test("the reader module exposes no write statement", () => {
    const source = readFileSync(
      join(import.meta.dir, "../../packages/store/src/readers.ts"),
      "utf8",
    );
    for (const word of [
      "insert into",
      "update ",
      "delete from",
      "drop ",
      "applyMigrations",
      "acquireWriterLock",
    ]) {
      expect(source.toLowerCase()).not.toContain(word);
    }
    expect(source).toContain("readonly: true");
  });

  test("a missing database is null and is never created", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-reader-missing-"));
    const path = join(directory, "patrol.db");
    try {
      expect(openStoreReader(path)).toBeNull();
      expect(existsSync(path)).toBe(false);
      expect(existsSync(`${path}-wal`)).toBe(false);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("it reads while a writer holds the store, without taking the writer lock", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const reader = openStoreReader(fixture.path);
      expect(reader).not.toBeNull();
      try {
        expect(reader?.board().map((card) => card.key)).toEqual(["card-1"]);
      } finally {
        reader?.close();
      }
      // The writer is still the only writer: its lock file is the one the reader never touched.
      expect(existsSync(`${fixture.path}.lock`)).toBe(true);
    } finally {
      fixture.cleanup();
    }
  });

  test("busy_timeout is the shared default, and a custom value is applied on both connections", () => {
    const fixture = tempStore();
    try {
      expect(fixture.store.busyTimeoutMs).toBe(DEFAULT_BUSY_TIMEOUT_MS);
      const reader = openStoreReader(fixture.path);
      try {
        expect(reader?.busyTimeoutMs).toBe(DEFAULT_BUSY_TIMEOUT_MS);
        expect(reader?.busyTimeoutPragma()).toBe(DEFAULT_BUSY_TIMEOUT_MS);
      } finally {
        reader?.close();
      }
      const custom = openStoreReader(fixture.path, { busyTimeoutMs: 1500 });
      try {
        expect(custom?.busyTimeoutMs).toBe(1500);
        expect(custom?.busyTimeoutPragma()).toBe(1500);
        expect(custom?.board()).toEqual([]);
      } finally {
        custom?.close();
      }
      const otherDirectory = mkdtempSync(join(tmpdir(), "patrol-reader-timeout-"));
      try {
        const customWriter = openStore(join(otherDirectory, "patrol.db"), { busyTimeoutMs: 1700 });
        expect(customWriter.busyTimeoutMs).toBe(1700);
        customWriter.close();
      } finally {
        rmSync(otherDirectory, { recursive: true, force: true });
      }
      // A zero or negative value is refused, not silently applied.
      expect(codeOf(() => openStoreReader(fixture.path, { busyTimeoutMs: -1 }))).toBe("open");
    } finally {
      fixture.cleanup();
    }
  });

  test("an older schema is refused with a migration error and is not migrated", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-reader-v1-"));
    const path = join(directory, "patrol.db");
    try {
      const old = new Database(path, { create: true });
      try {
        old.exec(
          "create table schema_migrations (version integer primary key, name text not null, applied_at integer not null)",
        );
        old.exec("insert into schema_migrations values (1, '0001_init', 1)");
      } finally {
        old.close();
      }
      const before = readFileSync(path);
      let message = "";
      try {
        openStoreReader(path);
      } catch (error) {
        message = error instanceof StoreError ? error.message : "";
      }
      expect(message).toContain("v1");
      expect(message).toContain(`v${MIGRATIONS.at(-1)?.version ?? -1}`);
      expect(message).toMatch(/patrol add|patrol start|openStore/);
      // Nothing was migrated or written by the attempt.
      const check = new Database(path, { readonly: true });
      try {
        const rows = check.query("select version from schema_migrations").all() as {
          version: number;
        }[];
        expect(rows.map((row) => row.version)).toEqual([1]);
      } finally {
        check.close();
      }
      expect(readFileSync(path).equals(before)).toBe(true);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("a database that is not a store is refused with a cause", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-reader-corrupt-"));
    const path = join(directory, "patrol.db");
    try {
      writeFileSync(path, "this is not a database");
      expect(codeOf(() => openStoreReader(path))).toBe("migration");
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("a closed reader refuses every read, like the writer", () => {
    const fixture = tempStore();
    try {
      const reader = openStoreReader(fixture.path);
      reader?.close();
      expect(codeOf(() => reader?.board())).toBe("closed");
      expect(codeOf(() => reader?.boardByColumn())).toBe("closed");
      expect(codeOf(() => reader?.cardView("card-1"))).toBe("closed");
      expect(codeOf(() => reader?.receiptForExecution("execution-1"))).toBe("closed");
      reader?.close();
    } finally {
      fixture.cleanup();
    }
  });

  test("the board and the card view are the writer's projections, in the same order", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-2", repo: "patrol", title: "Second" });
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "First" });
      const execution = fixture.store.startExecution({
        cardKey: "card-1",
        dispatchKey: "dispatch-1",
        slot: "reviewer",
        candidate: "claude",
      });
      fixture.store.putArtifact({
        cardKey: "card-1",
        kind: "patch",
        data: new TextEncoder().encode("patch"),
      });
      fixture.store.putArtifact({
        cardKey: "card-1",
        kind: "report",
        data: new TextEncoder().encode("report"),
      });
      fixture.store.putReceipt({
        executionId: execution.id,
        cardKey: "card-1",
        status: "ok",
        payload: { total: 93.8 },
      });
      const reader = openStoreReader(fixture.path);
      try {
        expect(reader?.board()).toEqual(fixture.store.board());
        expect(reader?.boardByColumn()).toEqual(fixture.store.boardByColumn());
        expect(reader?.cardView("card-1")).toEqual(fixture.store.cardView("card-1"));
        expect(reader?.receiptForExecution(execution.id)).toEqual(
          fixture.store.receiptForExecution(execution.id),
        );
        expect(reader?.cardView("absent")).toBeNull();
        expect(reader?.receiptForExecution("absent")).toBeNull();
      } finally {
        reader?.close();
      }
      const view = fixture.store.cardView("card-1");
      expect(view?.executions.map((entry) => entry.id)).toEqual([execution.id]);
      expect(view?.artifacts.map((artifact) => artifact.kind)).toEqual(["patch", "report"]);
      expect(view?.artifacts[0]?.content).toBe("patch");
      expect(view?.receipts[0]?.payload).toEqual({ total: 93.8 });
    } finally {
      fixture.cleanup();
    }
  });

  test("a payload that is not JSON reads as null instead of throwing", () => {
    const fixture = tempStore();
    try {
      const execution = (() => {
        fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
        return fixture.store.startExecution({
          cardKey: "card-1",
          dispatchKey: "dispatch-1",
          slot: "reviewer",
          candidate: "claude",
        });
      })();
      fixture.store.close();
      const raw = new Database(fixture.path, { readwrite: true });
      try {
        raw
          .query(
            "insert into receipts (id, execution_id, card_key, status, payload, created_at) values (?, ?, ?, ?, ?, ?)",
          )
          .run("receipt-1", execution.id, "card-1", "ok", "{ not json", 1);
      } finally {
        raw.close();
      }
      const reader = openStoreReader(fixture.path);
      try {
        const receipt = reader?.receiptForExecution(execution.id);
        expect(receipt?.payload).toBeNull();
        expect(reader?.cardView("card-1")?.receipts[0]?.payload).toBeNull();
      } finally {
        reader?.close();
      }
    } finally {
      fixture.cleanup();
    }
  });

  test("a writer committing in the middle of a read does not tear the snapshot", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      let writer: Database | undefined;
      let fired = false;
      const reader = openStoreReaderWithHook(fixture.path, () => {
        // Runs after the schema check and before the first SELECT: the snapshot is not fixed yet.
        if (fired) return;
        fired = true;
        writer ??= new Database(fixture.path, { readwrite: true });
        writer.exec(
          "insert into cards (key, repo, title, description, column_name, state, stage, workflow, generation, created_at, updated_at) values ('card-2', 'patrol', 'Late', '', 'backlog', 'ready', null, 'default', 1, 5000, 5000)",
        );
      });
      try {
        const board = reader?.board() ?? [];
        expect(board.map((card) => card.key)).toEqual(["card-1"]);
        // A later read sees the committed row: the snapshot was per read, not pinned forever.
        expect(reader?.board().map((card) => card.key)).toEqual(["card-1", "card-2"]);
      } finally {
        writer?.close();
        reader?.close();
      }
    } finally {
      fixture.cleanup();
    }
  });

  test("the writer's getters work inside a transaction without a nested BEGIN", () => {
    const fixture = tempStore();
    try {
      fixture.store.transaction(() => {
        fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
        expect(fixture.store.board().map((card) => card.key)).toEqual(["card-1"]);
        expect(fixture.store.cardView("card-1")?.card.key).toBe("card-1");
        expect(fixture.store.boardByColumn().backlog).toHaveLength(1);
        expect(fixture.store.receiptForExecution("absent")).toBeNull();
      });
      const reader = openStoreReader(fixture.path);
      try {
        expect(reader?.board().map((card) => card.key)).toEqual(["card-1"]);
      } finally {
        reader?.close();
      }
    } finally {
      fixture.cleanup();
    }
  });

  test("a read-only connection reads a WAL store while its -wal and -shm files exist", () => {
    const fixture = tempStore();
    // A second connection keeps the store open and the WAL files on disk, which is the state a CLI read meets
    // while another Patrol process is running.
    const wal = new Database(fixture.path, { readwrite: true });
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      expect(existsSync(`${fixture.path}-wal`)).toBe(true);
      expect(existsSync(`${fixture.path}-shm`)).toBe(true);
      const reader = openStoreReader(fixture.path);
      try {
        expect(reader?.board().map((card) => card.key)).toEqual(["card-1"]);
      } finally {
        reader?.close();
      }
    } finally {
      wal.close();
      fixture.cleanup();
    }
  });
});
