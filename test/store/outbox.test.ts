import { describe, expect, test } from "bun:test";
import { tempStore } from "./helpers.ts";

describe("outbox", () => {
  test("the operation key makes the enqueue idempotent", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      expect(
        fixture.store.enqueueOutbox("card-1/status/running", "status", { state: "running" }),
      ).toBe(true);
      expect(
        fixture.store.enqueueOutbox("card-1/status/running", "status", { state: "running" }),
      ).toBe(false);
      const pending = fixture.store.pendingOutbox();
      expect(pending).toHaveLength(1);
      expect(pending[0]?.operationKey).toBe("card-1/status/running");
      expect(pending[0]?.state).toBe("pending");

      fixture.store.markOutboxDone("card-1/status/running");
      expect(fixture.store.pendingOutbox()).toEqual([]);
      // Marking it done again and re-enqueueing the same operation changes nothing.
      fixture.store.markOutboxDone("card-1/status/running");
      expect(fixture.store.enqueueOutbox("card-1/status/running", "status", {})).toBe(false);
      expect(fixture.store.pendingOutbox()).toEqual([]);
    } finally {
      fixture.cleanup();
    }
  });

  test("pending work is returned in creation order and respects the limit", () => {
    const fixture = tempStore();
    try {
      const clocked = fixture.store;
      clocked.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      for (const key of ["a", "b", "c"]) {
        clocked.enqueueOutbox(`op-${key}`, "comment", { key });
      }
      expect(clocked.pendingOutbox(2).map((row) => row.operationKey)).toEqual(["op-a", "op-b"]);
      expect(clocked.pendingOutbox().map((row) => row.operationKey)).toEqual([
        "op-a",
        "op-b",
        "op-c",
      ]);
    } finally {
      fixture.cleanup();
    }
  });
});
