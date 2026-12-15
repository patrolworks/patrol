import { describe, expect, test } from "bun:test";
import { StoreError } from "../../packages/store/src/index.ts";
import { tempStore } from "./helpers.ts";

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof StoreError ? error.code : "other";
  }
  return "none";
}

describe("executions", () => {
  test("a dispatch key runs once and a slot holds one running execution", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const first = fixture.store.startExecution({
        cardKey: "card-1",
        dispatchKey: "card-1/1/review/1/reviewer",
        slot: "reviewer",
        candidate: "claude",
      });
      expect(first.status).toBe("running");
      expect(fixture.store.activeExecution("reviewer")?.id).toBe(first.id);

      // The same dispatch key is the same attempt: it cannot be inserted twice.
      expect(
        codeOf(() =>
          fixture.store.startExecution({
            cardKey: "card-1",
            dispatchKey: "card-1/1/review/1/reviewer",
            slot: "other",
            candidate: "claude",
          }),
        ),
      ).toBe("constraint");
      // One running execution per slot, even for a different card.
      fixture.store.putCard({ key: "card-2", repo: "patrol", title: "Other" });
      expect(
        codeOf(() =>
          fixture.store.startExecution({
            cardKey: "card-2",
            dispatchKey: "card-2/1/review/1/reviewer",
            slot: "reviewer",
            candidate: "agy",
          }),
        ),
      ).toBe("constraint");

      fixture.store.finishExecution(first.id, "accepted", "done");
      expect(fixture.store.activeExecution("reviewer")).toBeNull();
      expect(fixture.store.executionByDispatchKey("card-1/1/review/1/reviewer")?.status).toBe(
        "accepted",
      );
      // The slot is free again for the next attempt.
      const next = fixture.store.startExecution({
        cardKey: "card-2",
        dispatchKey: "card-2/1/review/1/reviewer",
        slot: "reviewer",
        candidate: "agy",
      });
      expect(next.attempt).toBe(1);
      expect(fixture.store.activeExecution("reviewer")?.cardKey).toBe("card-2");
    } finally {
      fixture.cleanup();
    }
  });

  test("an execution cannot finish as running", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const execution = fixture.store.startExecution({
        cardKey: "card-1",
        dispatchKey: "k",
        slot: "s",
        candidate: "c",
      });
      expect(codeOf(() => fixture.store.finishExecution(execution.id, "running"))).toBe(
        "constraint",
      );
    } finally {
      fixture.cleanup();
    }
  });

  test("nextDispatch only returns ready cards without a running execution", () => {
    const fixture = tempStore({ now: () => 5 });
    try {
      fixture.store.putCard({ key: "backlog", repo: "patrol", title: "B" });
      fixture.store.putCard({ key: "ready-1", repo: "patrol", title: "R1" });
      fixture.store.putCard({ key: "ready-2", repo: "patrol", title: "R2" });
      fixture.store.transitionCard("ready-1", { state: "ready", stage: null });
      fixture.store.transitionCard("ready-2", { state: "ready", stage: null });
      expect(fixture.store.nextDispatch()?.key).toBe("ready-1");

      fixture.store.startExecution({
        cardKey: "ready-1",
        dispatchKey: "ready-1/1/work/1/slot",
        slot: "slot",
        candidate: "c",
      });
      expect(fixture.store.nextDispatch()?.key).toBe("ready-2");

      fixture.store.transitionCard("ready-2", { state: "running", stage: null });
      expect(fixture.store.nextDispatch()).toBeNull();
    } finally {
      fixture.cleanup();
    }
  });
});
