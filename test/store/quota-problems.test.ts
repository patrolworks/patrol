import { describe, expect, test } from "bun:test";
import { signature } from "../../packages/kernel/src/problems.ts";
import { tempStore } from "./helpers.ts";

describe("holds", () => {
  test("a hold never shortens and keeps the newest reason and seen time", () => {
    const clock = { value: 1_000 };
    const fixture = tempStore({ now: () => clock.value });
    try {
      fixture.store.setQuota("claude", 5_000, "quota: harness claude held");
      expect(fixture.store.quotaFor("claude")).toEqual({
        harness: "claude",
        expiresAt: 5_000,
        reason: "quota: harness claude held",
        seenAt: 1_000,
      });
      // An earlier expiry arrives: the hold keeps the later one, the reason is the new one.
      clock.value = 2_000;
      fixture.store.setQuota("claude", 3_000, "quota: harness claude held again");
      const hold = fixture.store.quotaFor("claude");
      expect(hold?.expiresAt).toBe(5_000);
      expect(hold?.reason).toBe("quota: harness claude held again");
      expect(hold?.seenAt).toBe(2_000);
      expect(fixture.store.listQuotas().map((row) => row.harness)).toEqual(["claude"]);
      expect(fixture.store.quotaFor("absent")).toBeNull();
    } finally {
      fixture.cleanup();
    }
  });

  test("holds are listed in harness order", () => {
    const fixture = tempStore();
    try {
      fixture.store.setQuota("claude", 9_000, "quota: harness claude held");
      fixture.store.setQuota("pi", 9_000, "quota: harness pi held");
      expect(fixture.store.listQuotas().map((row) => row.harness)).toEqual(["claude", "pi"]);
    } finally {
      fixture.cleanup();
    }
  });
});

describe("problems", () => {
  test("a problem with an execution dedupes on the execution, the kind and the signature", () => {
    const fixture = tempStore({ now: () => 10 });
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const execution = fixture.store.startExecution({
        cardKey: "card-1",
        dispatchKey: "dispatch-1",
        slot: "A",
        candidate: "fake",
      });
      expect(
        fixture.store.recordProblemOnce({
          cardKey: "card-1",
          executionId: execution.id,
          kind: "infra",
          signature: "dispatch/infra/A",
          summary: "infra: A failed",
        }),
      ).toBe(true);
      // A replay of the same failure adds nothing.
      expect(
        fixture.store.recordProblemOnce({
          cardKey: "card-1",
          executionId: execution.id,
          kind: "infra",
          signature: "dispatch/infra/A",
          summary: "infra: A failed",
        }),
      ).toBe(false);
      // A different slot is a different problem.
      expect(
        fixture.store.recordProblemOnce({
          cardKey: "card-1",
          executionId: execution.id,
          kind: "infra",
          signature: "dispatch/infra/B",
          summary: "infra: B failed",
        }),
      ).toBe(true);
      const rows = fixture.store.problemsForCard("card-1");
      expect(rows).toHaveLength(2);
      expect(rows.map((row) => row.executionId)).toEqual([execution.id, execution.id]);
      expect(rows.map((row) => row.kind)).toEqual(["infra", "infra"]);
    } finally {
      fixture.cleanup();
    }
  });

  test("a card-level problem dedupes on the canonical summary, so rounds and slots stay distinct", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const skip = (round: number, slot: string): string =>
        `quota: harness ${slot} held (generation 1, round ${round}, slot ${slot}, candidate opaque-${slot})`;
      expect(
        fixture.store.recordProblemOnce({
          cardKey: "card-1",
          kind: "quota",
          signature: signature(skip(1, "A")),
          summary: skip(1, "A"),
        }),
      ).toBe(true);
      // Same round, another slot: a second row.
      expect(
        fixture.store.recordProblemOnce({
          cardKey: "card-1",
          kind: "quota",
          signature: signature(skip(1, "B")),
          summary: skip(1, "B"),
        }),
      ).toBe(true);
      // Another round, same slot: a third row.
      expect(
        fixture.store.recordProblemOnce({
          cardKey: "card-1",
          kind: "quota",
          signature: signature(skip(2, "A")),
          summary: skip(2, "A"),
        }),
      ).toBe(true);
      // The replay of any of them adds nothing.
      expect(
        fixture.store.recordProblemOnce({
          cardKey: "card-1",
          kind: "quota",
          signature: signature(skip(1, "A")),
          summary: skip(1, "A"),
        }),
      ).toBe(false);
      const rows = fixture.store.problemsForCard("card-1");
      expect(rows).toHaveLength(3);
      expect(rows.map((row) => row.summary)).toEqual([skip(1, "A"), skip(1, "B"), skip(2, "A")]);
      expect(rows[0]?.executionId).toBeNull();
    } finally {
      fixture.cleanup();
    }
  });
});
