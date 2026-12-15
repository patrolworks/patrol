import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  readBoard,
  readBoardByColumn,
  readCardView,
  readReceiptForExecution,
  stateDbPath,
} from "../../packages/engine/src/read.ts";
import { openStore, openStoreReader } from "../../packages/store/src/index.ts";

const engineRead = join(import.meta.dir, "../../packages/engine/src/read.ts");

describe("engine read layer", () => {
  test("it holds no SQL, no driver and no schema records of its own", () => {
    const source = readFileSync(engineRead, "utf8");
    expect(source).not.toContain("bun:sqlite");
    expect(source).not.toContain("new Database");
    expect(source.toLowerCase()).not.toContain("select ");
    expect(source).not.toContain("insert ");
    expect(source).not.toMatch(/\bCardRecord\b/);
    expect(source).not.toMatch(/\bExecutionRecord\b/);
    expect(source).toContain("openStoreReader");
  });

  test("a missing database reads as an empty board and a null view", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-engine-read-"));
    try {
      const path = stateDbPath(directory);
      expect(readBoard(path)).toEqual([]);
      expect(readBoardByColumn(path).backlog).toEqual([]);
      expect(readCardView(path, "card-1")).toBeNull();
      expect(readReceiptForExecution(path, "execution-1")).toBeNull();
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  test("the engine reads exactly what the store reads, including the stage", () => {
    const directory = mkdtempSync(join(tmpdir(), "patrol-engine-read-"));
    try {
      const path = stateDbPath(directory);
      const store = openStore(path);
      const card = store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      store.putCard({ key: "card-0", repo: "patrol", title: "Earlier" });
      const execution = store.startExecution({
        cardKey: card.key,
        dispatchKey: "dispatch-1",
        slot: "spec-reviewer",
        candidate: "claude",
      });
      store.putReceipt({
        executionId: execution.id,
        cardKey: card.key,
        status: "ok",
        payload: { stage: "spec-review" },
      });
      store.close();

      const reader = openStoreReader(path);
      try {
        expect(readBoard(path)).toEqual(reader?.board() ?? []);
        expect(readBoardByColumn(path)).toEqual(
          reader?.boardByColumn() ?? {
            backlog: [],
            ready: [],
            running: [],
            review: [],
            done: [],
            blocked: [],
            discarded: [],
          },
        );
        const view = readCardView(path, "card-1");
        expect(view).toEqual(reader?.cardView("card-1") ?? null);
        expect(view?.executions[0]?.id).toBe(execution.id);
        expect(readReceiptForExecution(path, execution.id)?.payload).toEqual({
          stage: "spec-review",
        });
      } finally {
        reader?.close();
      }
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
