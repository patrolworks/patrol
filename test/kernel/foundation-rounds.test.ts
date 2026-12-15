import { expect, test } from "bun:test";
import {
  buildQuotaView,
  type ExecState,
  isQuota,
  MAX_QUOTA_FAILURES,
  producerOutcome,
  type RoundExecution,
  reviewSlots,
  view,
} from "../../packages/kernel/src/rounds.ts";

function ex(slot: string, retry: number, state: ExecState, reason = ""): RoundExecution {
  return { slot, infra_retry: retry, state, reason, result_status: null };
}

test("a quota failure does not spend a retry", () => {
  const rows = [
    ex("A", 0, "failed", "quota: usage limit"),
    ex("A", 1, "failed", "quota: usage limit"),
    ex("A", 2, "failed", "quota: usage limit"),
  ];
  const round = view("spec-review", ["A"], rows, 1);
  expect(round.dispatch.map((want) => [want.slot, want.infra_retry])).toEqual([["A", 3]]);
  expect(round.done).toBe(false);
});

test("infra failures run out", () => {
  const rows = [
    ex("A", 0, "failed", "quota: x"),
    ex("A", 1, "failed", "boom"),
    ex("A", 2, "failed", "boom"),
  ];
  const round = view("spec-review", ["A"], rows, 1);
  expect(round.done).toBe(true);
  expect(round.results[0]?.status).toBe("failed");
  expect(round.results[0]?.reason).toBe("boom");
});

test("a fresh round dispatches every slot deterministically", () => {
  const round = view("build", ["A", "B", "C"], [], 2);
  expect(round.dispatch).toEqual([
    { stage: "build", slot: "A", infra_retry: 0 },
    { stage: "build", slot: "B", infra_retry: 0 },
    { stage: "build", slot: "C", infra_retry: 0 },
  ]);
  expect(round.done).toBe(false);
});

test("isQuota only matches a failed turn whose reason starts with the prefix", () => {
  expect(isQuota(ex("A", 0, "failed", "quota: x"))).toBe(true);
  expect(isQuota(ex("A", 0, "failed", "x"))).toBe(false);
  expect(isQuota(ex("A", 0, "accepted", "quota: x"))).toBe(false);
});

test("endless quota failures end the slot", () => {
  const rows = Array.from({ length: MAX_QUOTA_FAILURES }, (_, index) =>
    ex("A", index, "failed", "quota: x"),
  );
  const round = view("spec-review", ["A"], rows, 2);
  expect(round.done).toBe(true);
  expect(round.results[0]?.status).toBe("failed");
});

test("a waiting slot is not dispatched and the round is not done", () => {
  const round = view("spec", ["A"], [], 1, new Set(["A"]));
  expect(round.dispatch).toEqual([]);
  expect(round.waiting).toEqual(["A"]);
  expect(round.done).toBe(false);
});

test("accepted and running slots become results and running entries", () => {
  const accepted: RoundExecution = {
    slot: "A",
    infra_retry: 0,
    state: "accepted",
    reason: "",
    result_status: "succeeded",
  };
  const running = ex("B", 0, "running");
  const round = view("spec", ["A", "B"], [accepted, running], 1);
  expect(round.results).toEqual([
    { slot: "A", status: "succeeded", execution: accepted, reason: "" },
  ]);
  expect(round.running).toEqual(["B"]);
  expect(round.done).toBe(false);
});

test("producer outcome and review slots", () => {
  const succeeded = {
    slot: "A",
    status: "succeeded",
    execution: ex("A", 0, "accepted"),
    reason: "",
  };
  const blocked = {
    slot: "B",
    status: "blocked",
    execution: ex("B", 0, "accepted", "need a spec"),
    reason: "need a spec",
  };
  const failed = {
    slot: "C",
    status: "failed",
    execution: ex("C", 0, "failed", "boom"),
    reason: "boom",
  };
  expect(producerOutcome([succeeded])).toEqual({ kind: "ProducerSucceeded" });
  expect(producerOutcome([blocked])).toEqual({
    kind: "StepBlocked",
    reason: "candidate B: need a spec",
  });
  expect(producerOutcome([failed]).kind).toBe("StepBlocked");
  expect(reviewSlots([succeeded, failed])).toEqual(["A"]);
});

const held = { slot: "B", infra_retry: 1, harness: "h", reason: "usage limit", until: 42 };
const delivery = { ...ex("A", 0, "accepted"), result_status: "succeeded", candidate_sha: "commit" };
const failure = { ...ex("B", 0, "failed", "worker unavailable"), candidate_sha: null };

test("an accepted Build result needs a successful status and a commit to close a quota-held slot", () => {
  for (const row of [
    { ...delivery, candidate_sha: null },
    { ...delivery, result_status: null },
    { ...delivery, result_status: "blocked" },
    delivery,
  ]) {
    const executions = [row, failure];
    const base = view("build", ["A", "B"], executions, 1);
    const round = buildQuotaView(base, executions, [held], []);
    expect(round.dispatch).toEqual([]);
    expect(round.waiting).toEqual(["B"]);
    expect(round.quotaWaits).toEqual([held]);
    expect(round.proposedClosures).toEqual(row === delivery ? [held] : []);
    expect(round.done).toBe(false);
    expect(buildQuotaView(base, executions, [], []).dispatch).toEqual([
      { stage: "build", slot: "B", infra_retry: 1 },
    ]);
  }
});

test("a saved quota closure ends only its pending request after the quota expires", () => {
  const executions = [delivery, failure];
  const base = view("build", ["A", "B", "C"], executions, 1);
  const closed = buildQuotaView(base, executions, [], [held]);
  expect(closed.results).toContainEqual({
    slot: "B",
    status: "skipped_quota",
    reason: held.reason,
    execution: failure,
  });
  expect(closed.dispatch).toEqual([{ stage: "build", slot: "C", infra_retry: 0 }]);
  expect(closed.done).toBe(false);

  const active = [...executions, { ...ex("C", 0, "running"), candidate_sha: null }];
  const running = buildQuotaView(view("build", ["A", "B", "C"], active, 1), active, [], [held]);
  expect(running.running).toEqual(["C"]);
  expect(running.done).toBe(false);
  expect(
    buildQuotaView(view("build", ["A", "B"], executions, 1), executions, [], [held]).done,
  ).toBe(true);
});

test("an initial request can be quota-held and an exhausted infrastructure failure stays terminal", () => {
  const initial = { ...held, infra_retry: 0 };
  const base = view("build", ["A", "B"], [delivery], 0);
  expect(buildQuotaView(base, [delivery], [initial], []).proposedClosures).toEqual([initial]);
  expect(buildQuotaView(base, [delivery], [initial], [initial]).results).toContainEqual({
    slot: "B",
    status: "skipped_quota",
    reason: held.reason,
    execution: null,
  });

  const executions = [delivery, failure];
  const exhausted = buildQuotaView(
    view("build", ["A", "B"], executions, 0),
    executions,
    [held],
    [],
  );
  expect(exhausted.results).toContainEqual({
    slot: "B",
    status: "failed",
    reason: failure.reason,
    execution: failure,
  });
  expect(exhausted.done).toBe(true);
});
