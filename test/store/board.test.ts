import { describe, expect, test } from "bun:test";
import { openStore, StoreError } from "../../packages/store/src/index.ts";
import { tempStore } from "./helpers.ts";

describe("board", () => {
  test("a card is created once, moves between columns and survives a reopen", () => {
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
      expect(created.state).toBe("idle");

      // ensure is idempotent: a second call must not reset a card that already moved.
      const moved = fixture.store.moveCard("card-1", "ready", "queued");
      expect(moved.columnName).toBe("ready");
      expect(moved.state).toBe("queued");
      const ensured = fixture.store.ensureCard({ key: "card-1", repo: "patrol", title: "other" });
      expect(ensured.title).toBe("Ship the store");
      expect(ensured.columnName).toBe("ready");

      expect(fixture.store.listBoard("ready").map((card) => card.key)).toEqual(["card-1"]);
      expect(fixture.store.listBoard("backlog")).toEqual([]);
      expect(fixture.store.getCard("missing")).toBeNull();

      fixture.store.close();
      const reopened = openStore(fixture.path);
      try {
        const card = reopened.getCard("card-1");
        expect(card?.columnName).toBe("ready");
        expect(card?.state).toBe("queued");
        expect(reopened.schemaVersion).toBe(1);
      } finally {
        reopened.close();
      }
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

  test("moving a card that does not exist is refused with a stable code", () => {
    const fixture = tempStore();
    try {
      let code = "none";
      try {
        fixture.store.moveCard("absent", "done");
      } catch (error) {
        code = error instanceof StoreError ? error.code : "other";
      }
      expect(code).toBe("constraint");
    } finally {
      fixture.cleanup();
    }
  });
});
