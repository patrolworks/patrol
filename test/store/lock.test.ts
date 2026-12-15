import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore, StoreError } from "../../packages/store/src/index.ts";

function errorCode(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof StoreError ? error.code : "other";
  }
  return "none";
}

describe("single writer", () => {
  test("a second writer is refused while the first holds the store", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-store-lock-"));
    const path = join(directory, "patrol.db");
    try {
      const first = openStore(path);
      try {
        expect(existsSync(`${path}.lock`)).toBe(true);
        let message = "";
        try {
          openStore(path);
        } catch (error) {
          if (error instanceof StoreError) message = error.message;
        }
        expect(message).toContain("another writer holds the store");
      } finally {
        first.close();
      }
      expect(existsSync(`${path}.lock`)).toBe(false);
      // Once the writer is gone, the store opens again and keeps its data.
      const second = openStore(path);
      second.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      expect(second.listBoard()).toHaveLength(1);
      second.close();
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("an immediate transaction holds the write lock before any statement runs", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-store-immediate-"));
    const path = join(directory, "patrol.db");
    try {
      const store = openStore(path);
      try {
        store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
        store.transaction(() => {
          // A second connection must not be able to start its own immediate transaction while ours is open,
          // even though this callback has not written anything yet: that is what BEGIN IMMEDIATE buys.
          const rival = new Database(path, { readwrite: true });
          try {
            rival.exec("pragma busy_timeout = 10");
            let refused = false;
            try {
              rival.exec("begin immediate");
              rival.exec("rollback");
            } catch (error) {
              refused = /busy|locked/i.test(error instanceof Error ? error.message : "");
            }
            expect(refused).toBe(true);
          } finally {
            rival.close();
          }
        });
      } finally {
        store.close();
      }
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("a lock left by a process that is gone is reclaimed", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-store-stale-"));
    const path = join(directory, "patrol.db");
    try {
      // pid 0 is never a live process, so this lock is stale by construction.
      writeFileSync(`${path}.lock`, "0\n", "utf8");
      const store = openStore(path);
      try {
        expect(store.schemaVersion).toBe(2);
      } finally {
        store.close();
      }
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("a closed store refuses further work with a stable code", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-store-closed-"));
    try {
      const store = openStore(join(directory, "patrol.db"));
      store.close();
      expect(errorCode(() => store.listBoard())).toBe("closed");
      store.close();
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
