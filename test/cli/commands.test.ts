import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "../..");
const CLI = join(ROOT, "apps/cli/src/main.ts");
const PLUGINS = "plugins";
const R15 = "test/fixtures/r1.5";
const R22 = "test/fixtures/r2.2";

interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

interface TempDir {
  dir: string;
  cleanup: () => void;
}

function tempState(): TempDir {
  const dir = mkdtempSync(join(tmpdir(), "patrol-r23-cli-"));
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function spawnEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) env[key] = value;
  }
  delete env.PATROL_STATE;
  return env;
}

async function run(args: readonly string[]): Promise<CliResult> {
  const proc = Bun.spawn([CLI, ...args], {
    cwd: ROOT,
    env: spawnEnv(),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { code, stdout, stderr };
}

function asRecord(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("expected an object");
  }
  return value as Record<string, unknown>;
}

function asArray(value: unknown): unknown[] {
  if (!Array.isArray(value)) throw new Error("expected an array");
  return value;
}

async function addCard(stateDir: string, key: string, title: string): Promise<CliResult> {
  return run([
    "add",
    "--state",
    stateDir,
    "--repo",
    "acme/web",
    "--title",
    title,
    "--description",
    "Fixture card description.",
    "--key",
    key,
  ]);
}

async function showJson(stateDir: string, key: string): Promise<Record<string, unknown>> {
  const result = await run(["show", key, "--state", stateDir, "--json"]);
  expect(result.code).toBe(0);
  return asRecord(JSON.parse(result.stdout));
}

async function statusJson(stateDir: string, key: string): Promise<Record<string, unknown>> {
  const result = await run(["status", key, "--state", stateDir, "--json"]);
  expect(result.code).toBe(0);
  return asRecord(JSON.parse(result.stdout));
}

describe("CLI command requests (R2.3)", () => {
  test("help documents every operator command and its options", async () => {
    const help = await run(["help"]);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain("Patrol CLI");
    for (const name of [
      "add",
      "approve",
      "retry",
      "revise",
      "restart",
      "discard",
      "stop",
      "board",
      "show",
      "start",
      "status",
    ]) {
      expect(help.stdout).toContain(name);
    }
    for (const option of [
      "--state",
      "--config",
      "--plugins",
      "--selection",
      "--feedback",
      "--reason",
      "--feedback",
      "--json",
    ]) {
      expect(help.stdout).toContain(option);
    }
  });

  test("manual handoff approve, revise, restart and discard go through requests and keep history", async () => {
    const state = tempState();
    try {
      expect((await addCard(state.dir, "M-CLI", "Manual CLI card")).code).toBe(0);
      const started = await run([
        "start",
        "M-CLI",
        "--state",
        state.dir,
        "--config",
        `${R22}/patrol.yaml`,
        "--workflow",
        "fast",
        "--plugins",
        PLUGINS,
      ]);
      expect(started.code).toBe(0);
      expect(started.stdout).toContain("M-CLI: review/awaiting-approval");
      expect(started.stdout).toContain("winner=A");
      const waiting = await showJson(state.dir, "M-CLI");
      expect(asRecord(waiting.card).columnName).toBe("review");
      expect(asRecord(waiting.card).state).toBe("awaiting-approval");
      expect(asRecord(waiting.card).stage).toBe("spec-review");
      const firstSelection = asRecord(asArray(waiting.selections)[0]);
      expect(firstSelection.round).toBe(1);
      expect(firstSelection.winnerExecution).not.toBeNull();
      expect(asArray(waiting.selections)).toHaveLength(1);
      expect(asArray(waiting.artifacts)).toHaveLength(1);
      expect(asArray(waiting.requests)).toHaveLength(0);

      const missingSelection = await run(["approve", "M-CLI", "--state", state.dir]);
      expect(missingSelection.code).toBe(2);
      expect(missingSelection.stderr).toContain("requires --selection");
      expect(asArray((await showJson(state.dir, "M-CLI")).requests)).toHaveLength(0);

      const invalidSelection = await run([
        "approve",
        "M-CLI",
        "--selection",
        "no-such-selection",
        "--state",
        state.dir,
      ]);
      expect(invalidSelection.code).not.toBe(0);
      expect(invalidSelection.stderr).toContain("no selection");
      const afterInvalid = await showJson(state.dir, "M-CLI");
      expect(asRecord(afterInvalid.card).state).toBe("awaiting-approval");
      expect(asArray(afterInvalid.requests)).toHaveLength(1);
      const invalidRequest = asRecord(asArray(afterInvalid.requests)[0]);
      expect(invalidRequest.kind).toBe("command");
      expect(String(invalidRequest.outcome)).toMatch(/^error: /);
      expect(invalidRequest.handledAt).not.toBeNull();
      expect(asRecord(invalidRequest.payload).command).toEqual({
        kind: "approve",
        arg: "no-such-selection",
      });

      const feedbackTooLong = await run([
        "revise",
        "M-CLI",
        "--feedback",
        "x".repeat(20_000),
        "--state",
        state.dir,
        "--config",
        `${R22}/patrol.yaml`,
        "--plugins",
        PLUGINS,
      ]);
      expect(feedbackTooLong.code).toBe(2);
      expect(feedbackTooLong.stderr).toContain("revise feedback is over 16 KiB");
      expect(asArray((await showJson(state.dir, "M-CLI")).requests)).toHaveLength(1);

      const feedback = "tighten the acceptance criteria and cover the failure path";
      const revised = await run([
        "revise",
        "M-CLI",
        "--feedback",
        feedback,
        "--state",
        state.dir,
        "--config",
        `${R22}/patrol.yaml`,
        "--plugins",
        PLUGINS,
      ]);
      expect(revised.code).toBe(0);
      expect(revised.stdout).toContain(
        "card M-CLI: Review/awaiting-approval stage=spec-review round=2",
      );
      expect(revised.stdout).toContain("winner=A");
      const afterRevise = await showJson(state.dir, "M-CLI");
      expect(asRecord(afterRevise.card).state).toBe("awaiting-approval");
      expect(asRecord(afterRevise.card).stage).toBe("spec-review");
      expect(asArray(afterRevise.selections).map((entry) => asRecord(entry).round)).toEqual([1, 2]);
      const secondSelection = asRecord(asArray(afterRevise.selections)[1]);
      expect(secondSelection.winnerExecution).not.toBeNull();
      expect(asArray(afterRevise.requests)).toHaveLength(2);
      const reviseRequest = asRecord(asArray(afterRevise.requests)[1]);
      expect(reviseRequest.outcome).toBe("ok");
      expect(asRecord(reviseRequest.payload).command).toEqual({ kind: "revise", arg: feedback });
      const revisedReceipts = asArray(afterRevise.receipts)
        .map(asRecord)
        .filter((receipt) => asRecord(receipt.payload).round === 2);
      expect(revisedReceipts).toHaveLength(2);
      expect(
        revisedReceipts.every((receipt) => {
          const payload = asRecord(receipt.payload);
          return JSON.stringify(payload.feedback).includes(feedback);
        }),
      ).toBe(true);
      expect(
        revisedReceipts.some((receipt) => {
          const payload = asRecord(receipt.payload);
          const envelope = asRecord(payload.task_envelope ?? payload.reviewer_envelope);
          return Array.isArray(envelope.feedback) && envelope.feedback.includes(feedback);
        }),
      ).toBe(true);
      const revisedExecutions = asArray(afterRevise.executions).map(asRecord);
      expect(new Set(revisedExecutions.map((entry) => entry.dispatchKey)).size).toBe(
        revisedExecutions.length,
      );
      expect(revisedExecutions.filter((entry) => entry.round === 2)).toHaveLength(2);
      expect(revisedExecutions.some((entry) => entry.status === "running")).toBe(false);

      const approvedSecond = await run([
        "approve",
        "M-CLI",
        "--selection",
        String(secondSelection.id),
        "--state",
        state.dir,
      ]);
      expect(approvedSecond.code).toBe(0);
      expect(approvedSecond.stdout).toContain(
        "card M-CLI: Running/running stage=spec-review round=2",
      );
      expect(approvedSecond.stdout).toContain("winner=A");
      const running = await showJson(state.dir, "M-CLI");
      expect(asRecord(running.card).columnName).toBe("running");
      expect(asRecord(running.card).state).toBe("running");
      expect(asRecord(running.card).stage).toBe("spec-review");
      expect(asArray(running.selections).map((entry) => asRecord(entry).round)).toEqual([1, 2]);
      expect(asArray(running.artifacts)).toHaveLength(2);
      expect(asArray(running.requests)).toHaveLength(3);
      const okRequest = asRecord(asArray(running.requests)[2]);
      expect(okRequest.outcome).toBe("ok");
      expect(okRequest.handledAt).not.toBeNull();
      expect(asRecord(okRequest.payload).command).toEqual({
        kind: "approve",
        arg: secondSelection.id,
      });
      const statusHuman = await run(["status", "M-CLI", "--state", state.dir]);
      expect(statusHuman.stdout).toContain("M-CLI: running/running stage=spec-review");
      expect(statusHuman.stdout).toContain("requests: 3 latest=#3 kind=command outcome=ok");
      const showHuman = await run(["show", "M-CLI", "--state", state.dir]);
      expect(showHuman.stdout).toContain("Requests:");
      expect(showHuman.stdout).toContain("outcome=ok");
      const boardHuman = await run(["board", "--state", state.dir]);
      expect(boardHuman.stdout).toContain("Running (1)");
      expect(boardHuman.stdout).toContain("state=running stage=spec-review");

      const restarted = await run([
        "restart",
        "M-CLI",
        "spec",
        "--state",
        state.dir,
        "--config",
        `${R22}/patrol.yaml`,
        "--plugins",
        PLUGINS,
      ]);
      expect(restarted.code).toBe(0);
      expect(restarted.stdout).toContain(
        "card M-CLI: Review/awaiting-approval stage=spec-review round=3",
      );
      const afterRestart = await showJson(state.dir, "M-CLI");
      expect(asArray(afterRestart.selections).map((entry) => asRecord(entry).round)).toEqual([
        1, 2, 3,
      ]);
      expect(asArray(afterRestart.requests)).toHaveLength(4);
      expect(asRecord(asArray(afterRestart.requests)[3]).outcome).toBe("ok");
      expect(asRecord(asRecord(asArray(afterRestart.requests)[3]).payload).command).toEqual({
        kind: "restart",
        arg: "spec",
      });

      const discarded = await run([
        "discard",
        "M-CLI",
        "--reason",
        "superseded by a smaller card",
        "--state",
        state.dir,
      ]);
      expect(discarded.code).toBe(0);
      expect(discarded.stdout).toContain("card M-CLI: Discarded/discarded");
      const afterDiscard = await showJson(state.dir, "M-CLI");
      expect(asRecord(afterDiscard.card).columnName).toBe("discarded");
      expect(asRecord(afterDiscard.card).state).toBe("discarded");
      expect(asRecord(afterDiscard.card).stage).toBeNull();
      expect(asArray(afterDiscard.selections)).toHaveLength(3);
      expect(asArray(afterDiscard.artifacts)).toHaveLength(3);
      expect(asArray(afterDiscard.requests)).toHaveLength(5);
      const discardRequest = asRecord(asArray(afterDiscard.requests)[4]);
      expect(discardRequest.outcome).toBe("ok");
      expect(asRecord(discardRequest.payload).command).toEqual({
        kind: "discard",
        arg: "superseded by a smaller card",
      });
      const statusAfter = await statusJson(state.dir, "M-CLI");
      expect(asRecord(statusAfter.card).state).toBe("discarded");
      expect(asArray(statusAfter.requests)).toHaveLength(5);
      expect(asArray(statusAfter.selections)).toHaveLength(3);
      const executionsAfter = asArray(statusAfter.executions).map(asRecord);
      expect(executionsAfter.some((entry) => entry.status === "running")).toBe(false);
    } finally {
      state.cleanup();
    }
  });

  test("retry from blocked and stopped, stop via request and fail-closed restart plan/build", async () => {
    const state = tempState();
    try {
      expect((await addCard(state.dir, "B-CLI", "Blocked CLI card")).code).toBe(0);
      const blocked = await run([
        "start",
        "B-CLI",
        "--state",
        state.dir,
        "--config",
        `${R15}/blocked.yaml`,
        "--plugins",
        PLUGINS,
      ]);
      expect(blocked.code).toBe(0);
      expect(blocked.stdout).toContain("B-CLI: blocked/blocked");
      expect((await showJson(state.dir, "B-CLI")).card).toBeDefined();
      const retried = await run([
        "retry",
        "B-CLI",
        "--state",
        state.dir,
        "--config",
        `${R15}/patrol.yaml`,
        "--plugins",
        PLUGINS,
      ]);
      expect(retried.code).toBe(0);
      expect(retried.stdout).toContain("card B-CLI: Done/done stage=spec-review round=2");
      expect(retried.stdout).toContain("winner=A");
      const afterRetry = await showJson(state.dir, "B-CLI");
      expect(asRecord(afterRetry.card).state).toBe("done");
      expect(asArray(afterRetry.selections).map((entry) => asRecord(entry).round)).toEqual([1, 2]);
      expect(asRecord(asArray(afterRetry.selections)[1]).winnerExecution).not.toBeNull();
      expect(asRecord(asArray(afterRetry.requests)[0]).outcome).toBe("ok");
      expect(asRecord(asRecord(asArray(afterRetry.requests)[0]).payload).command).toEqual({
        kind: "retry",
        arg: null,
      });

      expect((await addCard(state.dir, "S-CLI", "Stopped CLI card")).code).toBe(0);
      const stopped = await run(["stop", "S-CLI", "--state", state.dir]);
      expect(stopped.code).toBe(0);
      expect(stopped.stdout).toContain("card S-CLI: Blocked/stopped");
      const afterStop = await showJson(state.dir, "S-CLI");
      expect(asRecord(afterStop.card).state).toBe("stopped");
      expect(asRecord(afterStop.card).columnName).toBe("blocked");
      expect(asRecord(afterStop.card).stage).toBeNull();
      expect(asArray(afterStop.requests)).toHaveLength(1);
      const stopRequest = asRecord(asArray(afterStop.requests)[0]);
      expect(stopRequest.kind).toBe("command");
      expect(stopRequest.outcome).toBe("ok");
      expect(stopRequest.handledAt).not.toBeNull();
      expect(asRecord(stopRequest.payload).command).toEqual({ kind: "stop", arg: null });
      const retriedStopped = await run([
        "retry",
        "S-CLI",
        "--state",
        state.dir,
        "--config",
        `${R15}/patrol.yaml`,
        "--plugins",
        PLUGINS,
      ]);
      expect(retriedStopped.code).toBe(0);
      expect(retriedStopped.stdout).toContain("card S-CLI: Done/done stage=spec-review round=1");
      const afterStoppedRetry = await showJson(state.dir, "S-CLI");
      expect(asArray(afterStoppedRetry.selections)).toHaveLength(1);
      expect(asRecord(asArray(afterStoppedRetry.selections)[0]).winnerExecution).not.toBeNull();
      expect(asArray(afterStoppedRetry.requests)).toHaveLength(2);
      expect(asRecord(asArray(afterStoppedRetry.requests)[1]).outcome).toBe("ok");

      expect((await addCard(state.dir, "P-CLI", "Restart fail closed")).code).toBe(0);
      expect((await run(["stop", "P-CLI", "--state", state.dir])).code).toBe(0);
      const beforePlan = await showJson(state.dir, "P-CLI");
      for (const phase of ["plan", "build"]) {
        const failed = await run([
          "restart",
          "P-CLI",
          phase,
          "--state",
          state.dir,
          "--config",
          `${R15}/patrol.yaml`,
          "--plugins",
          PLUGINS,
        ]);
        expect(failed.code).not.toBe(0);
        expect(failed.stderr).toContain(`restart ${phase}`);
        expect(failed.stderr).toContain("R3");
        const after = await showJson(state.dir, "P-CLI");
        expect(after.card).toEqual(beforePlan.card);
        expect(after.executions).toEqual(beforePlan.executions);
        expect(after.selections).toEqual(beforePlan.selections);
        const lastRequest = asRecord(asArray(after.requests).at(-1));
        expect(String(lastRequest.outcome)).toMatch(/^error: /);
        expect(lastRequest.handledAt).not.toBeNull();
        expect(asRecord(lastRequest.payload).command).toEqual({ kind: "restart", arg: phase });
      }
      const restartedSpec = await run([
        "restart",
        "P-CLI",
        "spec",
        "--state",
        state.dir,
        "--config",
        `${R15}/patrol.yaml`,
        "--plugins",
        PLUGINS,
      ]);
      expect(restartedSpec.code).toBe(0);
      expect(restartedSpec.stdout).toContain("card P-CLI: Done/done stage=spec-review round=1");
      const afterSpecRestart = await showJson(state.dir, "P-CLI");
      expect(asRecord(afterSpecRestart.card).state).toBe("done");
      expect(asArray(afterSpecRestart.selections)).toHaveLength(1);
      expect(asRecord(asArray(afterSpecRestart.selections)[0]).winnerExecution).not.toBeNull();
    } finally {
      state.cleanup();
    }
  });

  test("CLI usage errors and invalid states do not enqueue or mutate", async () => {
    const state = tempState();
    try {
      expect((await addCard(state.dir, "ERR-CLI", "CLI errors")).code).toBe(0);
      const tooLongReason = await run([
        "discard",
        "ERR-CLI",
        "--reason",
        "x".repeat(501),
        "--state",
        state.dir,
      ]);
      expect(tooLongReason.code).toBe(2);
      expect(tooLongReason.stderr).toContain("discard reason is over 500 bytes");
      expect(asArray((await showJson(state.dir, "ERR-CLI")).requests)).toHaveLength(0);

      const missingFeedback = await run(["revise", "ERR-CLI", "--state", state.dir]);
      expect(missingFeedback.code).toBe(2);
      expect(missingFeedback.stderr).toContain("requires --feedback");
      expect(asArray((await showJson(state.dir, "ERR-CLI")).requests)).toHaveLength(0);

      const badPhase = await run(["restart", "ERR-CLI", "deploy", "--state", state.dir]);
      expect(badPhase.code).toBe(2);
      expect(badPhase.stderr).toContain("restart needs spec, plan or build");
      expect(asArray((await showJson(state.dir, "ERR-CLI")).requests)).toHaveLength(0);

      const missingCard = await run([
        "approve",
        "NO-SUCH-CARD",
        "--selection",
        "selection-1",
        "--state",
        state.dir,
      ]);
      expect(missingCard.code).not.toBe(0);
      expect(missingCard.stderr).toContain("not on the board");

      const started = await run([
        "start",
        "ERR-CLI",
        "--state",
        state.dir,
        "--config",
        `${R15}/patrol.yaml`,
        "--plugins",
        PLUGINS,
      ]);
      expect(started.code).toBe(0);
      const doneBefore = await showJson(state.dir, "ERR-CLI");
      const invalidDiscard = await run(["discard", "ERR-CLI", "--state", state.dir]);
      expect(invalidDiscard.code).not.toBe(0);
      expect(invalidDiscard.stderr).toContain("discard is not allowed in state done");
      const after = await showJson(state.dir, "ERR-CLI");
      expect(after.card).toEqual(doneBefore.card);
      expect(after.executions).toEqual(doneBefore.executions);
      expect(after.artifacts).toEqual(doneBefore.artifacts);
      expect(after.selections).toEqual(doneBefore.selections);
      expect(asArray(after.requests)).toHaveLength(1);
      const request = asRecord(asArray(after.requests)[0]);
      expect(String(request.outcome)).toMatch(/^error: /);
      expect(request.handledAt).not.toBeNull();
      expect(asRecord(request.payload).command).toEqual({ kind: "discard", arg: null });

      const stopDone = await run(["stop", "ERR-CLI", "--state", state.dir]);
      expect(stopDone.code).not.toBe(0);
      expect(stopDone.stderr).toContain("done");
      const afterStop = await showJson(state.dir, "ERR-CLI");
      expect(afterStop.card).toEqual(doneBefore.card);
      expect(asArray(afterStop.requests)).toHaveLength(2);
      expect(asRecord(asArray(afterStop.requests)[1]).outcome).toMatch(/^error: /);
    } finally {
      state.cleanup();
    }
  });

  test("stop, retry and discard print JSON with card, rounds, requests and outcomes", async () => {
    const state = tempState();
    try {
      expect((await addCard(state.dir, "J-1", "JSON command")).code).toBe(0);
      const stopped = await run(["stop", "J-1", "--state", state.dir, "--json"]);
      expect(stopped.code).toBe(0);
      const stopBody = asRecord(JSON.parse(stopped.stdout));
      expect(asRecord(stopBody.card).state).toBe("stopped");
      expect(asArray(stopBody.cancelled_executions)).toEqual([]);
      expect(asRecord(stopBody.request).outcome).toBe("ok");
      expect(asArray(asRecord(stopBody.view).requests)).toHaveLength(1);

      const retried = await run([
        "retry",
        "J-1",
        "--state",
        state.dir,
        "--config",
        `${R15}/patrol.yaml`,
        "--plugins",
        PLUGINS,
        "--json",
      ]);
      expect(retried.code).toBe(0);
      const retryBody = asRecord(JSON.parse(retried.stdout));
      expect(asRecord(retryBody.card).state).toBe("done");
      expect(asRecord(retryBody.card).stage).toBe("spec-review");
      const selection = asRecord(asArray(retryBody.selections)[0]);
      expect(selection.round).toBe(1);
      expect(selection.winnerExecution).not.toBeNull();
      expect(asRecord(retryBody.request).outcome).toBe("ok");
      expect(asArray(retryBody.requests)).toHaveLength(2);
      expect(asRecord(asArray(retryBody.requests)[1]).outcome).toBe("ok");
      const executions = asArray(retryBody.executions).map(asRecord);
      expect(executions.some((entry) => entry.status === "running")).toBe(false);
      expect(new Set(executions.map((entry) => entry.dispatchKey)).size).toBe(executions.length);

      expect((await addCard(state.dir, "J-2", "JSON discard")).code).toBe(0);
      expect((await run(["stop", "J-2", "--state", state.dir])).code).toBe(0);
      const discarded = await run([
        "discard",
        "J-2",
        "--reason",
        "duplicate",
        "--state",
        state.dir,
        "--json",
      ]);
      expect(discarded.code).toBe(0);
      const discardBody = asRecord(JSON.parse(discarded.stdout));
      expect(asRecord(discardBody.card).state).toBe("discarded");
      expect(asRecord(discardBody.card).stage).toBeNull();
      expect(asRecord(discardBody.request).outcome).toBe("ok");
      expect(asArray(discardBody.cancelled_executions)).toEqual([]);
      expect(asRecord(asArray(discardBody.requests).at(-1)).outcome).toBe("ok");
    } finally {
      state.cleanup();
    }
  });
});
