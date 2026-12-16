import { describe, expect, test } from "bun:test";
import { StoreError } from "../../packages/store/src/index.ts";
import { tempStore } from "./helpers.ts";

const encoder = new TextEncoder();

describe("receipts, scores and decisions", () => {
  test("a receipt is written once per execution and a score once per category", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const execution = fixture.store.startExecution({
        cardKey: "card-1",
        dispatchKey: "dispatch-1",
        slot: "reviewer",
        candidate: "claude",
      });
      fixture.store.putReceipt({
        executionId: execution.id,
        cardKey: "card-1",
        status: "ok",
        payload: { outcome: "accepted" },
      });
      expect(() =>
        fixture.store.putReceipt({
          executionId: execution.id,
          cardKey: "card-1",
          status: "ok",
          payload: {},
        }),
      ).toThrow(StoreError);

      fixture.store.putScore({
        executionId: execution.id,
        category: "correctness",
        score: 4,
        evidence: "tests",
      });
      let code = "none";
      try {
        fixture.store.putScore({
          executionId: execution.id,
          category: "correctness",
          score: 5,
          evidence: "again",
        });
      } catch (error) {
        code = error instanceof StoreError ? error.code : "other";
      }
      expect(code).toBe("constraint");
    } finally {
      fixture.cleanup();
    }
  });

  test("one decision per card round, with winner, reason and digests", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      fixture.store.putArtifact({
        cardKey: "card-1",
        kind: "patch",
        data: encoder.encode("patch"),
      });
      const winner = fixture.store.startExecution({
        cardKey: "card-1",
        dispatchKey: "winner",
        slot: "a",
        candidate: "claude",
      });
      const selection = fixture.store.recordSelection({
        cardKey: "card-1",
        round: 1,
        winnerExecution: winner.id,
        reason: "higher score",
        digests: { patch: "abc" },
      });
      expect(selection.winnerExecution).toBe(winner.id);
      expect(selection.reason).toBe("higher score");
      expect(JSON.parse(selection.digests)).toEqual({ patch: "abc" });

      let code = "none";
      try {
        fixture.store.recordSelection({
          cardKey: "card-1",
          round: 1,
          winnerExecution: winner.id,
          reason: "again",
        });
      } catch (error) {
        code = error instanceof StoreError ? error.code : "other";
      }
      expect(code).toBe("constraint");
    } finally {
      fixture.cleanup();
    }
  });

  test("quotas and problems are recorded once and counted", () => {
    const fixture = tempStore();
    try {
      fixture.store.setQuota("claude", 5_000, "weekly");
      expect(fixture.store.quotaFor("claude")).toMatchObject({
        harness: "claude",
        expiresAt: 5_000,
        reason: "weekly",
      });
      fixture.store.setQuota("claude", 9_000, "extended");
      expect(fixture.store.quotaFor("claude")?.expiresAt).toBe(9_000);
      expect(fixture.store.quotaFor("absent")).toBeNull();

      fixture.store.recordProblem({
        kind: "timeout",
        signature: "claude/timeout",
        summary: "the turn exceeded its deadline",
      });
      fixture.store.recordProblem({
        kind: "timeout",
        signature: "claude/timeout",
        summary: "again",
      });
      expect(fixture.store.problemCount("claude/timeout")).toBe(2);
    } finally {
      fixture.cleanup();
    }
  });
});
