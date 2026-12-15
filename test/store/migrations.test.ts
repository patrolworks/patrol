import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { currentVersion, MIGRATIONS, openStore } from "../../packages/store/src/index.ts";

describe("migrations", () => {
  test("the schema is applied once and reopening does not apply it again", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-store-migrations-"));
    const path = join(directory, "patrol.db");
    try {
      expect(MIGRATIONS.map((migration) => migration.version)).toEqual([1]);
      const first = openStore(path);
      expect(first.schemaVersion).toBe(1);
      first.close();

      const second = openStore(path);
      expect(second.schemaVersion).toBe(1);
      second.close();

      const raw = new Database(path, { readonly: true });
      try {
        const rows = raw.query("select version, name from schema_migrations").all() as {
          version: number;
          name: string;
        }[];
        expect(rows).toEqual([{ version: 1, name: "0001_init" }]);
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
        expect(currentVersion(raw)).toBe(1);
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
});
