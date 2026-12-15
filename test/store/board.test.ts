import { describe, expect, test } from "bun:test";
import { type CardState, COLUMN_OF_STATE, columnOf } from "../../packages/kernel/src/commands.ts";
import { openStore, StoreError } from "../../packages/store/src/index.ts";
import { tempStore } from "./helpers.ts";

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof StoreError ? error.code : "other";
  }
  return "none";
}

describe("board", () => {
  test("a card is created in backlog, transitions by cursor and survives a reopen", () => {
    const fixture = tempStore();
    try {
      const created = fixture.store.putCard({
        key: "card-1",
        repo: "patrol",
        title: "Ship the store",
        description: "sqlite",
      });
      expect(created.columnName).toBe("backlog");
      expect(created.generation).toBe(1);
      expect(created.state).toBe("backlog");
      expect(created.stage).toBeNull();

      const moved = fixture.store.transitionCard("card-1", { state: "ready", stage: null });
      expect(moved.columnName).toBe("ready");
      expect(moved.state).toBe("ready");
      expect(moved.stage).toBeNull();
      const running = fixture.store.transitionCard("card-1", {
        state: "running",
        stage: "spec",
      });
      expect(running.columnName).toBe("running");
      expect(running.stage).toBe("spec");

      // ensure is idempotent: a second call must not reset a card that already moved.
      const ensured = fixture.store.ensureCard({ key: "card-1", repo: "patrol", title: "other" });
      expect(ensured.title).toBe("Ship the store");
      expect(ensured.columnName).toBe("running");
      expect(ensured.state).toBe("running");
      expect(ensured.stage).toBe("spec");

      expect(fixture.store.listBoard("running").map((card) => card.key)).toEqual(["card-1"]);
      expect(fixture.store.listBoard("backlog")).toEqual([]);
      expect(fixture.store.getCard("missing")).toBeNull();

      fixture.store.close();
      const reopened = openStore(fixture.path);
      try {
        const card = reopened.getCard("card-1");
        expect(card?.columnName).toBe("running");
        expect(card?.state).toBe("running");
        expect(card?.stage).toBe("spec");
        expect(reopened.schemaVersion).toBe(2);
      } finally {
        reopened.close();
      }
    } finally {
      fixture.cleanup();
    }
  });

  test("putCard ignores a stray column input and never resets an existing cursor", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const stray = fixture.store.putCard({
        key: "card-2",
        repo: "patrol",
        title: "Card 2",
        ...({ column: "ready" } as object),
      });
      expect(stray.columnName).toBe("backlog");
      expect(stray.state).toBe("backlog");
      expect(stray.stage).toBeNull();

      fixture.store.transitionCard("card-1", {
        state: "awaiting-approval",
        stage: "spec-review",
      });
      const updated = fixture.store.putCard({
        key: "card-1",
        repo: "patrol",
        title: "Renamed",
        workflow: "fast",
      });
      expect(updated.title).toBe("Renamed");
      expect(updated.workflow).toBe("fast");
      expect(updated.columnName).toBe("review");
      expect(updated.state).toBe("awaiting-approval");
      expect(updated.stage).toBe("spec-review");
    } finally {
      fixture.cleanup();
    }
  });

  test("every canonical state projects through the single kernel column map", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const states: CardState[] = [
        "backlog",
        "running",
        "awaiting-approval",
        "blocked",
        "ready",
        "deploying",
        "done",
        "stopped",
        "discarded",
      ];
      expect(Object.keys(COLUMN_OF_STATE).sort()).toEqual([...states].sort());
      for (const state of states) {
        const stage = state === "backlog" || state === "discarded" ? null : "spec-review";
        const card = fixture.store.transitionCard("card-1", { state, stage });
        expect(card.state).toBe(state);
        expect(card.stage).toBe(stage);
        expect(card.columnName).toBe(columnOf(state));
      }
      expect(columnOf("stopped")).toBe("blocked");
      expect(columnOf("deploying")).toBe("running");
      expect(columnOf("awaiting-approval")).toBe("review");
    } finally {
      fixture.cleanup();
    }
  });

  test("transitionCard rejects states, stages and missing cards with stable errors", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      expect(
        codeOf(() =>
          fixture.store.transitionCard("card-1", {
            state: "queued" as CardState,
            stage: null,
          }),
        ),
      ).toBe("constraint");
      expect(
        codeOf(() =>
          fixture.store.transitionCard("card-1", {
            state: "running",
            stage: "deploy" as never,
          }),
        ),
      ).toBe("constraint");
      expect(
        codeOf(() => fixture.store.transitionCard("absent", { state: "done", stage: null })),
      ).toBe("constraint");
      const unchanged = fixture.store.getCard("card-1");
      expect(unchanged?.state).toBe("backlog");
      expect(unchanged?.stage).toBeNull();
      expect(unchanged?.columnName).toBe("backlog");
    } finally {
      fixture.cleanup();
    }
  });

  test("a transition inside a failed transaction keeps the previous cursor", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      expect(() =>
        fixture.store.transaction(() => {
          fixture.store.transitionCard("card-1", { state: "running", stage: "spec" });
          throw new StoreError("constraint", "rollback");
        }),
      ).toThrow(StoreError);
      const card = fixture.store.getCard("card-1");
      expect(card?.state).toBe("backlog");
      expect(card?.stage).toBeNull();
      expect(card?.columnName).toBe("backlog");
    } finally {
      fixture.cleanup();
    }
  });

  test("the board is listed in a stable order", () => {
    const fixture = tempStore({ now: () => 10 });
    try {
      fixture.store.putCard({ key: "b", repo: "patrol", title: "B" });
      fixture.store.putCard({ key: "a", repo: "patrol", title: "A" });
      expect(fixture.store.listBoard().map((card) => card.key)).toEqual(["a", "b"]);
    } finally {
      fixture.cleanup();
    }
  });

  test("a transaction that throws leaves nothing behind", () => {
    const fixture = tempStore();
    try {
      expect(() =>
        fixture.store.transaction(() => {
          fixture.store.putCard({ key: "tx-1", repo: "patrol", title: "rollback" });
          throw new StoreError("constraint", "stop here");
        }),
      ).toThrow(StoreError);
      expect(fixture.store.getCard("tx-1")).toBeNull();
    } finally {
      fixture.cleanup();
    }
  });
});
