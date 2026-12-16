import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  addCard,
  type CardView,
  drainCommandRequests,
  EngineError,
  enqueueCommandRequest,
  ensureBlindKey,
  executeCommand,
  readCardView,
  runSpec,
  SimulatedCrash,
  SPEC_CHECKPOINTS,
  type SpecCheckpoint,
  stateDbPath,
  stopCard,
} from "../../packages/engine/src/index.ts";
import { produceFakeSpec, reviewBlindSpec } from "../../packages/harness/src/index.ts";
import type { Command } from "../../packages/kernel/src/commands.ts";
import { openStore, Store } from "../../packages/store/src/index.ts";

const ROOT = resolve(import.meta.dir, "../..");
const PLUGINS = join(ROOT, "plugins");
const R15 = join(ROOT, "test/fixtures/r1.5");
const R22 = join(ROOT, "test/fixtures/r2.2");

interface TempState {
  dir: string;
  cleanup: () => void;
}

function tempState(): TempState {
  const dir = mkdtempSync(join(tmpdir(), "patrol-r23-commands-"));
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function asRecord(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("expected an object");
  }
  return value as Record<string, unknown>;
}

function viewOf(stateDir: string, key: string): CardView {
  const view = readCardView(stateDbPath(stateDir), key);
  if (view === null) throw new Error(`missing view for ${key}`);
  return view;
}

function noRunning(view: CardView): boolean {
  return view.executions.every((execution) => execution.status !== "running");
}

function uniqueDispatches(view: CardView): boolean {
  const keys = view.executions.map((execution) => execution.dispatchKey);
  return new Set(keys).size === keys.length;
}

function uniqueSelectionRounds(view: CardView): boolean {
  const rounds = view.selections.map((selection) => selection.round);
  return new Set(rounds).size === rounds.length;
}

function runAndDrain(
  stateDir: string,
  cardKey: string,
  command: Command,
  options: {
    enqueue?: {
      configPath?: string;
      pluginDirs?: string[];
      workflowName?: string;
    };
    drain?: {
      deps?: Parameters<typeof drainCommandRequests>[0]["deps"];
      checkpoint?: Parameters<typeof drainCommandRequests>[0]["checkpoint"];
    };
  } = {},
): ReturnType<typeof drainCommandRequests>[number] {
  const requestId = enqueueCommandRequest({
    stateDir,
    cardKey,
    command,
    ...(options.enqueue ?? {}),
  });
  const results = drainCommandRequests({ stateDir, ...(options.drain ?? {}) });
  const result = results.find((entry) => entry.requestId === requestId);
  if (result === undefined) throw new Error(`request ${requestId} was not consumed`);
  return result;
}

describe("command requests", () => {
  test("a request is consumed once with outcome ok and replay changes nothing", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "R-1", repo: "acme/web", title: "Request once" });
      const queued = enqueueCommandRequest({
        stateDir: state.dir,
        cardKey: "R-1",
        command: { kind: "stop", arg: null },
      });
      const first = drainCommandRequests({ stateDir: state.dir });
      expect(first).toHaveLength(1);
      expect(first[0]?.requestId).toBe(queued);
      expect(first[0]?.ok).toBe(true);
      expect(first[0]?.outcome).toBe("ok");
      const after = viewOf(state.dir, "R-1");
      expect(after.card.state).toBe("stopped");
      expect(after.requests).toHaveLength(1);
      expect(after.requests[0]?.kind).toBe("command");
      expect(after.requests[0]?.outcome).toBe("ok");
      expect(after.requests[0]?.claimedAt).not.toBeNull();
      expect(after.requests[0]?.handledAt).not.toBeNull();
      expect(asRecord(after.requests[0]?.payload).command).toEqual({ kind: "stop", arg: null });

      const second = drainCommandRequests({ stateDir: state.dir });
      expect(second).toEqual([]);
      const replay = viewOf(state.dir, "R-1");
      expect(replay.card).toEqual(after.card);
      expect(replay.requests).toEqual(after.requests);
      expect(replay.executions).toEqual(after.executions);
      expect(replay.selections).toEqual(after.selections);
    } finally {
      state.cleanup();
    }
  });

  test("invalid and crashed requests are closed with an error outcome and never left pending", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "R-BAD", repo: "acme/web", title: "Bad requests" });
      const store = openStore(stateDbPath(state.dir));
      try {
        store.enqueueRequest("command", "R-BAD", { bogus: true });
        store.enqueueRequest("command", null, { command: { kind: "stop", arg: null } });
        const claimed = store.enqueueRequest("command", "R-BAD", {
          command: { kind: "approve", arg: "missing" },
        });
        const stale = store.claimRequest("command");
        expect(stale?.id).not.toBe(claimed);
      } finally {
        store.close();
      }
      const before = viewOf(state.dir, "R-BAD");
      const results = drainCommandRequests({ stateDir: state.dir });
      expect(results.every((result) => !result.ok)).toBe(true);
      expect(results.some((result) => result.recovered === true)).toBe(true);
      const after = viewOf(state.dir, "R-BAD");
      expect(after.card).toEqual(before.card);
      expect(after.executions).toEqual(before.executions);
      expect(after.selections).toEqual(before.selections);
      expect(after.requests).toHaveLength(2);
      for (const request of after.requests) {
        expect(request.handledAt).not.toBeNull();
        expect(String(request.outcome)).toMatch(/^error: /);
      }
      expect(drainCommandRequests({ stateDir: state.dir })).toEqual([]);
    } finally {
      state.cleanup();
    }
  });

  test("missing card and invalid state complete with error outcomes without mutating anything", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "R-STATE", repo: "acme/web", title: "State" });
      runSpec({
        stateDir: state.dir,
        cardKey: "R-STATE",
        configPath: join(R15, "patrol.yaml"),
        pluginDirs: [PLUGINS],
      });
      const doneBefore = viewOf(state.dir, "R-STATE");
      for (const command of [
        { kind: "retry", arg: null },
        { kind: "revise", arg: "should not apply" },
        { kind: "restart", arg: "spec" },
        { kind: "approve", arg: "anything" },
      ] satisfies Command[]) {
        const result = runAndDrain(state.dir, "R-STATE", command);
        expect(result.ok).toBe(false);
        expect(result.outcome).toMatch(/^error: /);
      }
      const doneAfter = viewOf(state.dir, "R-STATE");
      expect(doneAfter.card).toEqual(doneBefore.card);
      expect(doneAfter.executions).toEqual(doneBefore.executions);
      expect(doneAfter.artifacts).toEqual(doneBefore.artifacts);
      expect(doneAfter.selections).toEqual(doneBefore.selections);
      expect(doneAfter.requests).toHaveLength(4);
      expect(doneAfter.requests.every((request) => request.handledAt !== null)).toBe(true);

      expect(() => runAndDrain(state.dir, "NOPE", { kind: "stop", arg: null })).toThrow(
        "is not on the board",
      );
      const raw = new Database(stateDbPath(state.dir), { readonly: true });
      try {
        const rows = raw
          .query("select count(*) as count from requests where card_key = 'NOPE'")
          .get() as {
          count: number;
        };
        expect(rows.count).toBe(0);
      } finally {
        raw.close();
      }
    } finally {
      state.cleanup();
    }
  });
});

describe("approve, handoff and rounds", () => {
  test("automatic handoff finishes done and manual handoff waits for approval preserving evidence", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "AUTO-1", repo: "acme/web", title: "Auto" });
      const auto = runSpec({
        stateDir: state.dir,
        cardKey: "AUTO-1",
        configPath: join(R15, "patrol.yaml"),
        pluginDirs: [PLUGINS],
      });
      expect(auto.card.columnName).toBe("done");
      expect(auto.card.state).toBe("done");
      expect(auto.card.stage).toBe("spec-review");
      expect(auto.view.selections).toHaveLength(1);
      expect(auto.view.selections[0]?.winnerExecution).not.toBeNull();

      addCard({ stateDir: state.dir, key: "MAN-1", repo: "acme/web", title: "Manual" });
      const manual = runSpec({
        stateDir: state.dir,
        cardKey: "MAN-1",
        configPath: join(R22, "patrol.yaml"),
        workflowName: "fast",
        pluginDirs: [PLUGINS],
      });
      expect(manual.card.columnName).toBe("review");
      expect(manual.card.state).toBe("awaiting-approval");
      expect(manual.card.stage).toBe("spec-review");
      expect(manual.view.selections).toHaveLength(1);
      const selection = manual.view.selections[0];
      expect(selection?.winnerExecution).not.toBeNull();
      expect(manual.view.artifacts).toHaveLength(1);
      expect(manual.view.executions.some((entry) => entry.status === "running")).toBe(false);

      const artifactId = manual.view.artifacts[0]?.id ?? "";
      const invalid = runAndDrain(state.dir, "MAN-1", {
        kind: "approve",
        arg: "missing-selection",
      });
      expect(invalid.ok).toBe(false);
      expect(invalid.outcome).toMatch(/^error: /);
      const stillWaiting = viewOf(state.dir, "MAN-1");
      expect(stillWaiting.card.state).toBe("awaiting-approval");
      expect(stillWaiting.card.stage).toBe("spec-review");
      expect(stillWaiting.artifacts.map((entry) => entry.id)).toEqual([artifactId]);
      expect(stillWaiting.selections).toHaveLength(1);

      const approved = runAndDrain(state.dir, "MAN-1", {
        kind: "approve",
        arg: selection?.id ?? "",
      });
      expect(approved.ok).toBe(true);
      expect(approved.outcome).toBe("ok");
      const running = viewOf(state.dir, "MAN-1");
      expect(running.card.columnName).toBe("running");
      expect(running.card.state).toBe("running");
      expect(running.card.stage).toBe("spec-review");
      expect(running.selections.map((entry) => entry.id)).toEqual([selection?.id ?? ""]);
      expect(running.artifacts.map((entry) => entry.id)).toEqual([artifactId]);
      expect(noRunning(running)).toBe(true);
      expect(running.requests.at(-1)?.outcome).toBe("ok");
      expect(running.requests.at(-1)?.handledAt).not.toBeNull();

      // Approving again in running (or an awaiting card whose selection has no winner) is refused untouched.
      const repeat = runAndDrain(state.dir, "MAN-1", {
        kind: "approve",
        arg: selection?.id ?? "",
      });
      expect(repeat.ok).toBe(false);
      const afterRepeat = viewOf(state.dir, "MAN-1");
      expect(afterRepeat.card).toEqual(running.card);
      expect(afterRepeat.requests.at(-1)?.outcome).toMatch(/^error: /);

      addCard({ stateDir: state.dir, key: "MAN-NULL", repo: "acme/web", title: "No winner" });
      const seeded = openStore(stateDbPath(state.dir));
      try {
        seeded.transitionCard("MAN-NULL", { state: "awaiting-approval", stage: "spec-review" });
        seeded.recordSelection({
          cardKey: "MAN-NULL",
          round: 1,
          winnerExecution: null,
          reason: "blocked: no eligible candidate",
        });
      } finally {
        seeded.close();
      }
      const nullSelection = viewOf(state.dir, "MAN-NULL").selections[0];
      const noWinner = runAndDrain(state.dir, "MAN-NULL", {
        kind: "approve",
        arg: nullSelection?.id ?? "",
      });
      expect(noWinner.ok).toBe(false);
      expect(noWinner.error).toContain("has no winner");
      const afterNoWinner = viewOf(state.dir, "MAN-NULL");
      expect(afterNoWinner.card.state).toBe("awaiting-approval");
      expect(afterNoWinner.card.stage).toBe("spec-review");
      expect(afterNoWinner.selections).toHaveLength(1);
    } finally {
      state.cleanup();
    }
  });

  test("retry from blocked starts a new round and preserves every old row and dispatch key", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "RETRY-B", repo: "acme/web", title: "Blocked retry" });
      const blocked = runSpec({
        stateDir: state.dir,
        cardKey: "RETRY-B",
        configPath: join(R15, "blocked.yaml"),
        pluginDirs: [PLUGINS],
      });
      expect(blocked.card.state).toBe("blocked");
      expect(blocked.card.columnName).toBe("blocked");
      expect(blocked.card.stage).toBe("spec-review");
      const before = blocked.view;
      expect(before.selections).toHaveLength(1);
      expect(before.selections[0]?.round).toBe(1);
      expect(before.selections[0]?.winnerExecution).toBeNull();
      const oldExecutionIds = before.executions.map((entry) => entry.id);
      const oldDispatchKeys = before.executions.map((entry) => entry.dispatchKey);
      const oldArtifactIds = before.artifacts.map((entry) => entry.id);
      const oldReceiptIds = before.receipts.map((entry) => entry.id);
      const oldScoreIds = before.scores.map((entry) => entry.id);
      const oldSelectionIds = before.selections.map((entry) => entry.id);

      const result = runAndDrain(
        state.dir,
        "RETRY-B",
        { kind: "retry", arg: null },
        {
          enqueue: { configPath: join(R15, "patrol.yaml"), pluginDirs: [PLUGINS] },
        },
      );
      expect(result.ok).toBe(true);
      expect(result.outcome).toBe("ok");
      const after = result.view;
      if (after === undefined) throw new Error("missing view");
      expect(after.card.state).toBe("done");
      expect(after.card.stage).toBe("spec-review");
      expect(noRunning(after)).toBe(true);
      expect(uniqueDispatches(after)).toBe(true);
      expect(uniqueSelectionRounds(after)).toBe(true);
      expect(after.selections.map((entry) => entry.round)).toEqual([1, 2]);
      const latest = after.selections.at(-1);
      expect(latest?.round).toBe(2);
      expect(latest?.winnerExecution).not.toBeNull();
      expect(latest?.reason).toContain("winner A");
      expect(after.selections.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldSelectionIds),
      );
      expect(after.executions.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldExecutionIds),
      );
      expect(after.executions.map((entry) => entry.dispatchKey)).toEqual(
        expect.arrayContaining(oldDispatchKeys),
      );
      expect(after.artifacts.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldArtifactIds),
      );
      expect(after.receipts.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldReceiptIds),
      );
      expect(after.scores.map((entry) => entry.id)).toEqual(expect.arrayContaining(oldScoreIds));
      const newDispatches = after.executions
        .filter((entry) => !oldDispatchKeys.includes(entry.dispatchKey))
        .map((entry) => entry.dispatchKey);
      expect(newDispatches.length).toBeGreaterThan(0);
      expect(newDispatches.every((key) => /\/(2\.1)$/.test(key))).toBe(true);
      expect(after.executions.filter((entry) => entry.round === 2)).toHaveLength(2);
      expect(after.requests.at(-1)?.outcome).toBe("ok");
      expect(after.requests.at(-1)?.handledAt).not.toBeNull();
    } finally {
      state.cleanup();
    }
  });

  test("retry from stopped works with no prior round, and restart plan/build fail closed untouched", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "RETRY-S", repo: "acme/web", title: "Stopped retry" });
      stopCard({ stateDir: state.dir, cardKey: "RETRY-S" });
      const retried = runAndDrain(
        state.dir,
        "RETRY-S",
        { kind: "retry", arg: null },
        {
          enqueue: { configPath: join(R15, "patrol.yaml"), pluginDirs: [PLUGINS] },
        },
      );
      expect(retried.ok).toBe(true);
      const done = retried.view;
      if (done === undefined) throw new Error("missing view");
      expect(done.card.state).toBe("done");
      expect(done.selections).toHaveLength(1);
      expect(done.selections[0]?.round).toBe(1);
      expect(done.selections[0]?.winnerExecution).not.toBeNull();
      expect(noRunning(done)).toBe(true);

      addCard({ stateDir: state.dir, key: "PLAN-1", repo: "acme/web", title: "Plan fail closed" });
      stopCard({ stateDir: state.dir, cardKey: "PLAN-1" });
      const before = viewOf(state.dir, "PLAN-1");
      for (const phase of ["plan", "build"] as const) {
        const result = runAndDrain(
          state.dir,
          "PLAN-1",
          { kind: "restart", arg: phase },
          {
            enqueue: { configPath: join(R15, "patrol.yaml"), pluginDirs: [PLUGINS] },
          },
        );
        expect(result.ok).toBe(false);
        expect(result.error).toContain(`restart ${phase}`);
        expect(result.error).toContain("R3");
        expect(result.outcome).toMatch(/^error: /);
        const after = viewOf(state.dir, "PLAN-1");
        expect(after.card).toEqual(before.card);
        expect(after.executions).toEqual(before.executions);
        expect(after.artifacts).toEqual(before.artifacts);
        expect(after.selections).toEqual(before.selections);
        expect(after.requests.at(-1)?.handledAt).not.toBeNull();
      }
      const restarted = runAndDrain(
        state.dir,
        "PLAN-1",
        { kind: "restart", arg: "spec" },
        {
          enqueue: { configPath: join(R15, "patrol.yaml"), pluginDirs: [PLUGINS] },
        },
      );
      expect(restarted.ok).toBe(true);
      expect(restarted.view?.card.state).toBe("done");
      expect(restarted.view?.selections[0]?.round).toBe(1);
    } finally {
      state.cleanup();
    }
  });

  test("revise from awaiting-approval creates round N+1 and carries feedback into envelopes and receipts", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "REV-1", repo: "acme/web", title: "Revise feedback" });
      const initial = runSpec({
        stateDir: state.dir,
        cardKey: "REV-1",
        configPath: join(R22, "patrol.yaml"),
        workflowName: "fast",
        pluginDirs: [PLUGINS],
      });
      expect(initial.card.state).toBe("awaiting-approval");
      expect(initial.card.workflow).toBe("fast");
      const before = initial.view;
      const oldExecutions = before.executions.map((entry) => entry.id);
      const oldArtifacts = before.artifacts.map((entry) => entry.id);
      const oldReceipts = before.receipts.map((entry) => entry.id);
      const oldSelections = before.selections.map((entry) => entry.id);
      const feedback = "tighten the acceptance criteria and cover the failure path";
      const revised = runAndDrain(
        state.dir,
        "REV-1",
        { kind: "revise", arg: feedback },
        {
          enqueue: { configPath: join(R22, "patrol.yaml"), pluginDirs: [PLUGINS] },
        },
      );
      expect(revised.ok).toBe(true);
      const after = revised.view;
      if (after === undefined) throw new Error("missing view");
      expect(after.card.state).toBe("awaiting-approval");
      expect(after.card.columnName).toBe("review");
      expect(after.card.stage).toBe("spec-review");
      expect(after.card.workflow).toBe("fast");
      expect(noRunning(after)).toBe(true);
      expect(uniqueDispatches(after)).toBe(true);
      expect(uniqueSelectionRounds(after)).toBe(true);
      expect(after.selections.map((entry) => entry.round)).toEqual([1, 2]);
      expect(after.selections.at(-1)?.winnerExecution).not.toBeNull();
      expect(after.selections.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldSelections),
      );
      expect(after.executions.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldExecutions),
      );
      expect(after.artifacts.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldArtifacts),
      );
      expect(after.receipts.map((entry) => entry.id)).toEqual(expect.arrayContaining(oldReceipts));
      const round2Receipts = after.receipts.filter((receipt) => {
        const payload = asRecord(receipt.payload);
        return payload.round === 2;
      });
      expect(round2Receipts).toHaveLength(2);
      for (const receipt of round2Receipts) {
        const payload = asRecord(receipt.payload);
        expect(payload.feedback).toEqual([feedback]);
      }
      const producerRound2 = round2Receipts.find(
        (receipt) => asRecord(receipt.payload).kind === "producer",
      );
      const reviewerRound2 = round2Receipts.find(
        (receipt) => asRecord(receipt.payload).kind === "reviewer",
      );
      expect(asRecord(asRecord(producerRound2?.payload).task_envelope).feedback).toEqual([
        feedback,
      ]);
      expect(asRecord(asRecord(reviewerRound2?.payload).reviewer_envelope).feedback).toEqual([
        feedback,
      ]);
      const round1Receipts = after.receipts.filter((receipt) => oldReceipts.includes(receipt.id));
      expect(round1Receipts).toHaveLength(2);
      for (const receipt of round1Receipts) {
        expect(asRecord(receipt.payload).feedback).toEqual([]);
      }
      expect(after.executions.filter((entry) => entry.round === 2)).toHaveLength(2);
      expect(
        after.executions
          .filter((entry) => entry.round === 2)
          .every((entry) => /\/(2\.1)$/.test(entry.dispatchKey)),
      ).toBe(true);
    } finally {
      state.cleanup();
    }
  });

  test("restart spec after a blocked review starts round N+1 without duplicating old rows", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "REST-1", repo: "acme/web", title: "Restart blocked" });
      const blocked = runSpec({
        stateDir: state.dir,
        cardKey: "REST-1",
        configPath: join(R15, "patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: {
          review: () => {
            throw new Error("transient review outage");
          },
        },
      });
      expect(blocked.card.state).toBe("blocked");
      expect(blocked.card.stage).toBe("spec-review");
      const before = blocked.view;
      expect(before.selections).toHaveLength(1);
      expect(before.selections[0]?.winnerExecution).toBeNull();
      const oldDispatchKeys = before.executions.map((entry) => entry.dispatchKey);
      const oldIds = {
        executions: before.executions.map((entry) => entry.id),
        artifacts: before.artifacts.map((entry) => entry.id),
        receipts: before.receipts.map((entry) => entry.id),
        selections: before.selections.map((entry) => entry.id),
      };
      const restarted = runAndDrain(
        state.dir,
        "REST-1",
        { kind: "restart", arg: "spec" },
        {
          enqueue: { configPath: join(R15, "patrol.yaml"), pluginDirs: [PLUGINS] },
        },
      );
      expect(restarted.ok).toBe(true);
      const after = restarted.view;
      if (after === undefined) throw new Error("missing view");
      expect(after.card.state).toBe("done");
      expect(after.card.stage).toBe("spec-review");
      expect(noRunning(after)).toBe(true);
      expect(uniqueDispatches(after)).toBe(true);
      expect(uniqueSelectionRounds(after)).toBe(true);
      expect(after.selections.map((entry) => entry.round)).toEqual([1, 2]);
      expect(after.selections.at(-1)?.winnerExecution).not.toBeNull();
      expect(after.executions.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldIds.executions),
      );
      expect(after.artifacts.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldIds.artifacts),
      );
      expect(after.receipts.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldIds.receipts),
      );
      expect(after.selections.map((entry) => entry.id)).toEqual(
        expect.arrayContaining(oldIds.selections),
      );
      expect(after.executions.map((entry) => entry.dispatchKey)).toEqual(
        expect.arrayContaining(oldDispatchKeys),
      );
      expect(
        after.executions
          .filter((entry) => entry.round === 2)
          .every((entry) => /\/(2\.1)$/.test(entry.dispatchKey)),
      ).toBe(true);
    } finally {
      state.cleanup();
    }
  });

  test("discard cancels a running execution, clears the stage and preserves artifacts and selections", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "DISC-1", repo: "acme/web", title: "Discard" });
      const store = openStore(stateDbPath(state.dir));
      let executionId = "";
      let artifactId = "";
      let selectionId = "";
      try {
        store.transitionCard("DISC-1", { state: "running", stage: "spec-review" });
        const execution = store.startExecution({
          cardKey: "DISC-1",
          dispatchKey: "DISC-1/1/spec/A/1",
          slot: "A",
          candidate: "analyst",
        });
        executionId = execution.id;
        artifactId = store.putArtifact({
          cardKey: "DISC-1",
          executionId: execution.id,
          kind: "spec",
          data: new TextEncoder().encode("# kept artifact"),
        }).id;
        selectionId = store.recordSelection({
          cardKey: "DISC-1",
          round: 1,
          winnerExecution: null,
          reason: "kept selection",
        }).id;
      } finally {
        store.close();
      }
      const result = runAndDrain(state.dir, "DISC-1", {
        kind: "discard",
        arg: "superseded by a smaller card",
      });
      expect(result.ok).toBe(true);
      expect(result.outcome).toBe("ok");
      expect(result.cancelledExecutions).toEqual([executionId]);
      const after = viewOf(state.dir, "DISC-1");
      expect(after.card.columnName).toBe("discarded");
      expect(after.card.state).toBe("discarded");
      expect(after.card.stage).toBeNull();
      expect(noRunning(after)).toBe(true);
      expect(after.executions[0]?.status).toBe("cancelled");
      expect(after.executions[0]?.reason).toBe(
        "discarded by operator: superseded by a smaller card",
      );
      expect(after.artifacts.map((entry) => entry.id)).toEqual([artifactId]);
      expect(after.selections.map((entry) => entry.id)).toEqual([selectionId]);
      expect(after.requests.at(-1)?.outcome).toBe("ok");
      expect(asRecord(after.requests.at(-1)?.payload).command).toEqual({
        kind: "discard",
        arg: "superseded by a smaller card",
      });
    } finally {
      state.cleanup();
    }
  });
});

describe("atomic command cleanup (N1/N2)", () => {
  test("stopCard finishes a running execution and transitions the card in one transaction", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "ATOM-STOP", repo: "acme/web", title: "Atomic stop" });
      const store = openStore(stateDbPath(state.dir));
      let executionId = "";
      try {
        store.transitionCard("ATOM-STOP", { state: "running", stage: "spec" });
        executionId = store.startExecution({
          cardKey: "ATOM-STOP",
          dispatchKey: "ATOM-STOP/1/spec/A/1",
          slot: "A",
          candidate: "analyst",
        }).id;
      } finally {
        store.close();
      }
      const raw = new Database(stateDbPath(state.dir));
      try {
        raw.exec(
          "create trigger refuse_stop before update on cards when new.state = 'stopped' begin select raise(abort, 'stop transition refused'); end;",
        );
      } finally {
        raw.close();
      }
      expect(() =>
        executeCommand({
          stateDir: state.dir,
          cardKey: "ATOM-STOP",
          command: { kind: "stop", arg: null },
        }),
      ).toThrow();
      const after = viewOf(state.dir, "ATOM-STOP");
      expect(after.card.state).toBe("running");
      expect(after.card.stage).toBe("spec");
      const execution = after.executions.find((entry) => entry.id === executionId);
      expect(execution?.status).toBe("running");
    } finally {
      state.cleanup();
    }
  });

  test("pre-accept producer failure finishes the execution with a problem before the blocked transition", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "ATOM-PRE", repo: "acme/web", title: "Atomic pre" });
      const raw = new Database(stateDbPath(state.dir));
      try {
        raw.exec(
          "create trigger refuse_blocked before update on cards when new.state = 'blocked' begin select raise(abort, 'blocked transition refused'); end;",
        );
      } finally {
        raw.close();
      }
      let error: unknown;
      try {
        runSpec({
          stateDir: state.dir,
          cardKey: "ATOM-PRE",
          configPath: join(R15, "patrol.yaml"),
          pluginDirs: [PLUGINS],
          deps: {
            produce: () => {
              throw new EngineError("harness", "producer failed before acceptance");
            },
          },
        });
      } catch (caught) {
        error = caught;
      }
      expect(error).toBeInstanceOf(EngineError);
      const after = viewOf(state.dir, "ATOM-PRE");
      expect(after.card.state).toBe("running");
      expect(after.card.stage).toBe("spec");
      expect(after.executions).toHaveLength(1);
      const execution = after.executions[0];
      expect(execution?.status).toBe("failed");
      expect(execution?.reason).toBe("infra: A failed");
      expect(after.selections).toEqual([]);
      const store = openStore(stateDbPath(state.dir));
      try {
        const problems = store.problemsForCard("ATOM-PRE");
        expect(problems).toHaveLength(1);
        expect(problems[0]).toMatchObject({
          executionId: execution?.id,
          kind: "infra",
          signature: "dispatch/infra/A",
          summary: "infra: A failed",
        });
      } finally {
        store.close();
      }
    } finally {
      state.cleanup();
    }
  });

  test("command stale cleanup and transition are one transaction", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "ATOM-CMD", repo: "acme/web", title: "Atomic cmd" });
      ensureBlindKey(state.dir);
      const store = openStore(stateDbPath(state.dir));
      let executionId = "";
      try {
        store.transitionCard("ATOM-CMD", { state: "running", stage: "spec" });
        executionId = store.startExecution({
          cardKey: "ATOM-CMD",
          dispatchKey: "ATOM-CMD/1/spec/A/1",
          slot: "A",
          candidate: "analyst",
        }).id;
      } finally {
        store.close();
      }
      const raw = new Database(stateDbPath(state.dir));
      try {
        raw.exec(
          "create trigger refuse_running_restart before update on cards when new.state = 'running' and new.stage = 'spec' begin select raise(abort, 'command transition refused'); end;",
        );
      } finally {
        raw.close();
      }
      expect(() =>
        executeCommand({
          stateDir: state.dir,
          cardKey: "ATOM-CMD",
          command: { kind: "restart", arg: "spec" },
          configPath: join(R15, "patrol.yaml"),
          pluginDirs: [PLUGINS],
        }),
      ).toThrow();
      const after = viewOf(state.dir, "ATOM-CMD");
      expect(after.card.state).toBe("running");
      expect(after.card.stage).toBe("spec");
      expect(after.executions.find((entry) => entry.id === executionId)?.status).toBe("running");
      expect(after.selections).toEqual([]);
    } finally {
      state.cleanup();
    }
  });

  test("restart spec after a N1 crash at every checkpoint recovers with no stale running or duplicates", () => {
    for (const point of SPEC_CHECKPOINTS) {
      const state = tempState();
      try {
        addCard({ stateDir: state.dir, key: "N1-1", repo: "acme/web", title: `Crash ${point}` });
        const checkpoint = (reached: SpecCheckpoint): void => {
          if (reached === point) throw new SimulatedCrash(point);
        };
        let crashed: unknown;
        try {
          runSpec({
            stateDir: state.dir,
            cardKey: "N1-1",
            configPath: join(R15, "patrol.yaml"),
            pluginDirs: [PLUGINS],
            checkpoint,
          });
        } catch (error) {
          crashed = error;
        }
        expect(crashed, point).toBeInstanceOf(SimulatedCrash);
        const before = viewOf(state.dir, "N1-1");
        if (before.card.state === "done") {
          expect(point).toBe("after-transition");
          expect(before.card.stage).toBe("spec-review");
          expect(noRunning(before)).toBe(true);
          expect(before.selections).toHaveLength(1);
          expect(before.selections[0]?.round).toBe(1);
          expect(before.selections[0]?.winnerExecution).not.toBeNull();
          const repeated = runSpec({
            stateDir: state.dir,
            cardKey: "N1-1",
            configPath: join(R15, "patrol.yaml"),
            pluginDirs: [PLUGINS],
          });
          expect(repeated.idempotent).toBe(true);
          const after = repeated.view;
          expect(after.executions).toEqual(before.executions);
          expect(after.artifacts).toEqual(before.artifacts);
          expect(after.selections).toEqual(before.selections);
          continue;
        }
        const oldExecutions = before.executions.map((entry) => entry.id);
        const oldArtifacts = before.artifacts.map((entry) => entry.id);
        const oldReceipts = before.receipts.map((entry) => entry.id);
        const oldScores = before.scores.map((entry) => entry.id);
        const oldSelections = before.selections.map((entry) => entry.id);
        const oldRunning = before.executions
          .filter((entry) => entry.status === "running")
          .map((entry) => entry.id);
        const recovered = executeCommand({
          stateDir: state.dir,
          cardKey: "N1-1",
          command: { kind: "restart", arg: "spec" },
          configPath: join(R15, "patrol.yaml"),
          pluginDirs: [PLUGINS],
        });
        expect(recovered.card.state, point).toBe("done");
        expect(recovered.card.columnName, point).toBe("done");
        expect(recovered.card.stage, point).toBe("spec-review");
        const after = recovered.view;
        expect(noRunning(after), point).toBe(true);
        expect(uniqueDispatches(after), point).toBe(true);
        expect(uniqueSelectionRounds(after), point).toBe(true);
        expect(after.selections.length, point).toBeGreaterThanOrEqual(1);
        const latest = after.selections.at(-1);
        expect(latest?.winnerExecution, point).not.toBeNull();
        expect(latest?.round, point).toBe(
          Math.max(...after.selections.map((entry) => entry.round)),
        );
        expect(after.executions.map((entry) => entry.id)).toEqual(
          expect.arrayContaining(oldExecutions),
        );
        expect(after.artifacts.map((entry) => entry.id)).toEqual(
          expect.arrayContaining(oldArtifacts),
        );
        expect(after.receipts.map((entry) => entry.id)).toEqual(
          expect.arrayContaining(oldReceipts),
        );
        expect(after.scores.map((entry) => entry.id)).toEqual(expect.arrayContaining(oldScores));
        expect(after.selections.map((entry) => entry.id)).toEqual(
          expect.arrayContaining(oldSelections),
        );
        for (const id of oldRunning) {
          const old = after.executions.find((entry) => entry.id === id);
          expect(old?.status === "failed" || old?.status === "cancelled", point).toBe(true);
          expect((old?.reason ?? "").length, point).toBeGreaterThan(0);
        }
        const artifactExecutions = after.artifacts
          .map((artifact) => artifact.executionId)
          .filter((id): id is string => id !== null);
        expect(new Set(artifactExecutions).size, point).toBe(artifactExecutions.length);
        const receiptExecutions = after.receipts.map((receipt) => receipt.executionId);
        expect(new Set(receiptExecutions).size, point).toBe(receiptExecutions.length);
        const scoreKeys = after.scores.map((score) => `${score.executionId}:${score.category}`);
        expect(new Set(scoreKeys).size, point).toBe(scoreKeys.length);
        const dispatchKeys = after.executions.map((entry) => entry.dispatchKey);
        expect(new Set(dispatchKeys).size, point).toBe(dispatchKeys.length);
      } finally {
        state.cleanup();
      }
    }
  });

  test("retry after crash plus stop recovers in a new round without duplicating dispatch keys", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "N1-RETRY", repo: "acme/web", title: "Crash retry" });
      expect(() =>
        runSpec({
          stateDir: state.dir,
          cardKey: "N1-RETRY",
          configPath: join(R15, "patrol.yaml"),
          pluginDirs: [PLUGINS],
          checkpoint: (point) => {
            if (point === "producer-start") throw new SimulatedCrash(point);
          },
        }),
      ).toThrow(SimulatedCrash);
      const crashed = viewOf(state.dir, "N1-RETRY");
      expect(crashed.card.state).toBe("running");
      const staleId = crashed.executions[0]?.id ?? "";
      expect(crashed.executions[0]?.status).toBe("running");
      const stopped = runAndDrain(state.dir, "N1-RETRY", { kind: "stop", arg: null });
      expect(stopped.ok).toBe(true);
      expect(stopped.view?.card.state).toBe("stopped");
      expect(stopped.view?.card.stage).toBe("spec");
      expect(stopped.view?.executions.find((entry) => entry.id === staleId)?.status).toBe(
        "cancelled",
      );
      const retried = runAndDrain(
        state.dir,
        "N1-RETRY",
        { kind: "retry", arg: null },
        {
          enqueue: { configPath: join(R15, "patrol.yaml"), pluginDirs: [PLUGINS] },
        },
      );
      expect(retried.ok).toBe(true);
      const after = retried.view;
      if (after === undefined) throw new Error("missing view");
      expect(after.card.state).toBe("done");
      expect(after.card.stage).toBe("spec-review");
      expect(noRunning(after)).toBe(true);
      expect(uniqueDispatches(after)).toBe(true);
      expect(after.selections).toHaveLength(1);
      expect(after.selections[0]?.round).toBe(2);
      expect(after.executions.some((entry) => entry.id === staleId)).toBe(true);
      expect(after.executions.filter((entry) => entry.round === 2)).toHaveLength(2);
    } finally {
      state.cleanup();
    }
  });

  test("producer and reviewer startExecution always precedes dispatching their turn (multi-candidate and new rounds)", () => {
    const state = tempState();
    const events: string[] = [];
    const originalStart = Store.prototype.startExecution;
    Store.prototype.startExecution = function (
      this: Store,
      input: Parameters<Store["startExecution"]>[0],
    ) {
      const execution = originalStart.call(this, input);
      events.push(`start:${execution.id}`);
      return execution;
    };
    let failReviews = true;
    const produce = (input: Parameters<typeof produceFakeSpec>[0]) => {
      events.push(`produce:${input.executionId}`);
      return produceFakeSpec(input);
    };
    const review = (request: Parameters<typeof reviewBlindSpec>[0]) => {
      events.push(`review:${request.envelope.execution_id}`);
      if (failReviews) throw new Error("round one reviews fail");
      return reviewBlindSpec(request);
    };
    try {
      addCard({ stateDir: state.dir, key: "N2-1", repo: "acme/web", title: "Order" });
      const first = runSpec({
        stateDir: state.dir,
        cardKey: "N2-1",
        configPath: join(R22, "patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: { produce, review },
      });
      expect(first.card.state).toBe("blocked");
      failReviews = false;
      const second = executeCommand({
        stateDir: state.dir,
        cardKey: "N2-1",
        command: { kind: "restart", arg: "spec" },
        configPath: join(R22, "patrol.yaml"),
        pluginDirs: [PLUGINS],
        deps: { produce, review },
      });
      expect(second.card.state).toBe("done");
      const starts = new Map<string, number>();
      const calls: Array<{ kind: string; id: string; index: number }> = [];
      events.forEach((event, index) => {
        const [kind, id] = event.split(":");
        if (kind === "start" && id !== undefined) starts.set(id, index);
        if ((kind === "produce" || kind === "review") && id !== undefined) {
          calls.push({ kind, id, index });
        }
      });
      expect(calls.filter((call) => call.kind === "produce")).toHaveLength(4);
      expect(calls.filter((call) => call.kind === "review").length).toBeGreaterThanOrEqual(4);
      for (const call of calls) {
        const startIndex = starts.get(call.id);
        expect(startIndex, `${call.kind} ${call.id}`).toBeDefined();
        expect(startIndex ?? -1, `${call.kind} ${call.id}`).toBeLessThan(call.index);
      }
    } finally {
      Store.prototype.startExecution = originalStart;
      state.cleanup();
    }
  });

  test("commands and drain forward an injected clock to the store", () => {
    const state = tempState();
    try {
      addCard({ stateDir: state.dir, key: "NOW-CMD", repo: "acme/web", title: "Clock command" });
      stopCard({ stateDir: state.dir, cardKey: "NOW-CMD" });
      const direct = executeCommand({
        stateDir: state.dir,
        cardKey: "NOW-CMD",
        command: { kind: "retry", arg: null },
        configPath: join(R15, "patrol.yaml"),
        pluginDirs: [PLUGINS],
        now: () => 5_555,
      });
      expect(direct.card.state).toBe("done");
      expect(direct.card.updatedAt).toBe(5_555);
      expect(direct.view.executions.every((entry) => entry.startedAt === 5_555)).toBe(true);
      expect(direct.view.executions.every((entry) => entry.finishedAt === 5_555)).toBe(true);
      expect(direct.view.artifacts.every((entry) => entry.createdAt === 5_555)).toBe(true);
      expect(direct.view.receipts.every((entry) => entry.createdAt === 5_555)).toBe(true);
      expect(direct.view.selections.every((entry) => entry.createdAt === 5_555)).toBe(true);

      addCard({ stateDir: state.dir, key: "NOW-DRAIN", repo: "acme/web", title: "Clock drain" });
      stopCard({ stateDir: state.dir, cardKey: "NOW-DRAIN" });
      const requestId = enqueueCommandRequest({
        stateDir: state.dir,
        cardKey: "NOW-DRAIN",
        command: { kind: "retry", arg: null },
        configPath: join(R15, "patrol.yaml"),
        pluginDirs: [PLUGINS],
        now: () => 6_666,
      });
      const results = drainCommandRequests({
        stateDir: state.dir,
        now: () => 7_777,
        deps: {
          produce: () => {
            throw new EngineError("harness", "boom");
          },
        },
      });
      const drained = results.find((entry) => entry.requestId === requestId);
      expect(drained?.ok).toBe(true);
      const after = drained?.view;
      if (after === undefined) throw new Error("missing drained view");
      expect(after.card.state).toBe("blocked");
      expect(after.card.stage).toBe("spec");
      expect(after.card.updatedAt).toBe(7_777);
      expect(after.executions[0]?.status).toBe("failed");
      expect(after.executions[0]?.reason).toBe("infra: A failed");
      expect(after.executions[0]?.startedAt).toBe(7_777);
      expect(after.executions[0]?.finishedAt).toBe(7_777);
      const request = after.requests.at(-1);
      expect(request?.requestedAt).toBe(6_666);
      expect(request?.claimedAt).toBe(7_777);
      expect(request?.handledAt).toBe(7_777);
      expect(request?.outcome).toBe("ok");
      const store = openStore(stateDbPath(state.dir));
      try {
        const problems = store.problemsForCard("NOW-DRAIN");
        expect(problems).toHaveLength(1);
        expect(problems[0]).toMatchObject({
          executionId: after.executions[0]?.id,
          kind: "infra",
          summary: "infra: A failed",
          happenedAt: 7_777,
        });
      } finally {
        store.close();
      }
    } finally {
      state.cleanup();
    }
  });
});
