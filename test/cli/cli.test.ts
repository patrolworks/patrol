import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "../..");
const CLI = join(ROOT, "apps/cli/src/main.ts");
const FIXTURES = join(ROOT, "test/fixtures/r1.5");

interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

interface TempDir {
  dir: string;
  cleanup: () => void;
}

function tempState(prefix = "patrol-r15-cli-"): TempDir {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  return {
    dir,
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

function spawnEnv(overrides: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) env[key] = value;
  }
  delete env.PATROL_STATE;
  return { ...env, ...overrides };
}

async function run(
  args: readonly string[],
  options: { env?: Record<string, string>; cwd?: string } = {},
): Promise<CliResult> {
  const proc = Bun.spawn([CLI, ...args], {
    cwd: options.cwd ?? ROOT,
    env: spawnEnv(options.env),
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

function fixtureCard(): {
  key: string;
  repo: string;
  title: string;
  description: string;
  workflow: string;
} {
  return JSON.parse(readFileSync(join(FIXTURES, "card.json"), "utf8")) as {
    key: string;
    repo: string;
    title: string;
    description: string;
    workflow: string;
  };
}

const CONFIG = "test/fixtures/r1.5/patrol.yaml";
const PLUGINS = "plugins";

async function addCard(
  state: string,
  key: string,
  title = "Add health endpoint",
): Promise<CliResult> {
  return run([
    "add",
    "--state",
    state,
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

describe("CLI help, version and usage errors", () => {
  test("help and version work through the real binary", async () => {
    const help = await run(["help"]);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain("Patrol CLI");
    for (const command of ["add", "board", "show", "start", "status", "stop"]) {
      expect(help.stdout).toContain(command);
    }
    expect(help.stdout).toContain("--state");
    const flagHelp = await run(["--help"]);
    expect(flagHelp.code).toBe(0);
    expect(flagHelp.stdout).toContain("Commands:");

    const packageJson = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
      version: string;
      bin?: Record<string, string>;
    };
    expect(packageJson.bin?.patrol).toBe("apps/cli/src/main.ts");
    for (const args of [["version"], ["--version"], ["-v"]]) {
      const result = await run(args);
      expect(result.code).toBe(0);
      expect(result.stdout.trim()).toBe(packageJson.version);
    }
  });

  test("usage and missing-card errors exit non-zero with human messages", async () => {
    const state = tempState();
    try {
      const unknownCommand = await run(["mystery"]);
      expect(unknownCommand.code).not.toBe(0);
      expect(unknownCommand.stderr).toContain("unknown command");

      const unknownFlag = await run(["board", "--bogus"]);
      expect(unknownFlag.code).not.toBe(0);
      expect(unknownFlag.stderr).toContain("unknown flag");

      const missingAdd = await run(["add", "--state", state.dir, "--repo", "acme/web"]);
      expect(missingAdd.code).not.toBe(0);
      expect(missingAdd.stderr).toContain("requires --key");

      const showMissing = await run(["show", "C-404", "--state", state.dir]);
      expect(showMissing.code).not.toBe(0);
      expect(showMissing.stderr).toContain("not found");

      const startMissing = await run([
        "start",
        "C-404",
        "--state",
        state.dir,
        "--config",
        CONFIG,
        "--plugins",
        PLUGINS,
      ]);
      expect(startMissing.code).not.toBe(0);
      expect(startMissing.stderr).toContain("not on the board");
    } finally {
      state.cleanup();
    }
  });
});

describe("CLI fake Spec vertical", () => {
  test("add, board, start, show and status persist and survive separate processes", async () => {
    const state = tempState();
    try {
      const card = fixtureCard();
      const added = await run([
        "add",
        "--state",
        state.dir,
        "--repo",
        card.repo,
        "--title",
        card.title,
        "--description",
        card.description,
        "--key",
        card.key,
        "--workflow",
        card.workflow,
      ]);
      expect(added.code).toBe(0);
      expect(added.stdout).toContain("C-1");
      expect(added.stdout).toContain("Backlog");
      expect(added.stdout).toContain("acme/web");

      const board = await run(["board", "--state", state.dir]);
      expect(board.code).toBe(0);
      expect(board.stdout).toContain("Backlog (1)");
      expect(board.stdout).toContain("C-1");
      const boardJson = await run(["board", "--state", state.dir, "--json"]);
      expect(boardJson.code).toBe(0);
      const columns = asRecord(asRecord(JSON.parse(boardJson.stdout)).columns);
      expect(asArray(columns.backlog).map((item) => asRecord(item).key)).toEqual(["C-1"]);
      expect(asArray(columns.done)).toEqual([]);

      // PATROL_STATE is honored when --state is omitted.
      const boardEnv = await run(["board"], { env: { PATROL_STATE: state.dir } });
      expect(boardEnv.code).toBe(0);
      expect(boardEnv.stdout).toContain("C-1");

      const started = await run([
        "start",
        "C-1",
        "--state",
        state.dir,
        "--config",
        CONFIG,
        "--plugins",
        PLUGINS,
      ]);
      expect(started.code).toBe(0);
      expect(started.stdout).toContain("C-1: done/done");
      expect(started.stdout).toContain("winner=A");
      expect(started.stdout).toContain("total 100");
      expect(started.stdout).toContain("selection:");
      expect(started.stdout).toContain("digests:");
      expect(started.stdout).toContain("artifact: spec");

      const status = await run(["status", "C-1", "--state", state.dir]);
      expect(status.code).toBe(0);
      expect(status.stdout).toContain("C-1: done/done stage=spec-review");
      expect(status.stdout).toContain("execution:");
      expect(status.stdout).toContain("selection:");
      expect(status.stdout).toContain("winner=A");
      expect(status.stdout).toContain("total 100");
      expect(status.stdout).toContain("artifact: spec");

      const boardAfter = await run(["board", "--state", state.dir]);
      expect(boardAfter.code).toBe(0);
      expect(boardAfter.stdout).toContain("Done (1)");
      expect(boardAfter.stdout).toContain("stage=spec-review");
      const boardAfterJson = JSON.parse(
        (await run(["board", "--state", state.dir, "--json"])).stdout,
      ) as Record<string, unknown>;
      const doneColumn = asArray(asRecord(boardAfterJson.columns).done);
      expect(asRecord(doneColumn[0]).stage).toBe("spec-review");

      const showJsonResult = await run(["show", "C-1", "--state", state.dir, "--json"]);
      expect(showJsonResult.code).toBe(0);
      const view = asRecord(JSON.parse(showJsonResult.stdout));
      const viewCard = asRecord(view.card);
      expect(viewCard.columnName).toBe("done");
      expect(viewCard.state).toBe("done");
      expect(viewCard.stage).toBe("spec-review");
      const executions = asArray(view.executions);
      expect(executions).toHaveLength(2);
      const artifacts = asArray(view.artifacts);
      expect(artifacts).toHaveLength(1);
      const artifact = asRecord(artifacts[0]);
      expect(artifact.kind).toBe("spec");
      expect(String(artifact.content)).toContain("# Goal");
      expect(String(artifact.content)).toContain(card.title);
      const receipts = asArray(view.receipts);
      expect(receipts).toHaveLength(2);
      const producerReceipt = receipts.find((entry) => asRecord(entry).status === "succeeded");
      const reviewerReceipt = receipts.find((entry) => asRecord(entry).status === "scored");
      if (producerReceipt === undefined || reviewerReceipt === undefined) {
        throw new Error("missing receipts");
      }
      const producerPayload = asRecord(asRecord(producerReceipt).payload);
      const reviewerPayload = asRecord(asRecord(reviewerReceipt).payload);
      const digest = String(producerPayload.rubric_sha256);
      expect(digest).toMatch(/^[0-9a-f]{64}$/);
      expect(asRecord(reviewerPayload.blind).rubric_sha256).toBe(digest);
      const scoreReceipt = asRecord(reviewerPayload.score);
      const rawScore = asRecord(scoreReceipt.raw);
      const normalizedScore = asRecord(scoreReceipt.normalized);
      expect(rawScore.schema_version).toBe(1);
      expect(rawScore.status).toBe("scored");
      expect(rawScore.rubric_sha256).toBe(digest);
      expect(normalizedScore.rubric_sha256).toBe(digest);
      expect(Object.hasOwn(rawScore, "adjusted")).toBe(false);
      expect(Object.hasOwn(normalizedScore, "adjusted")).toBe(false);
      expect(reviewerPayload.decision).toBeNull();
      const persona = asRecord(producerPayload.persona);
      expect(persona.agent).toBe("patrol-analyst:analyst");
      expect(String(persona.digest)).toMatch(/^[0-9a-f]{64}$/);
      expect(asArray(persona.skills_used).length).toBeGreaterThan(0);

      const scores = asArray(view.scores);
      expect(scores).toHaveLength(2);
      const selections = asArray(view.selections);
      expect(selections).toHaveLength(1);
      const selection = asRecord(selections[0]);
      expect(selection.reason).toContain("winner A");
      const producer = executions.find((entry) => asRecord(entry).slot === "A");
      expect(selection.winnerExecution).toBe(asRecord(producer).id);
      const digests = asRecord(selection.digests);
      expect(digests.artifact).toBe(artifact.sha256);
      expect(digests.rubric).toBe(digest);
      expect(asRecord(digests.candidates).A).toBe(artifact.sha256);

      const statusJsonResult = await run(["status", "C-1", "--state", state.dir, "--json"]);
      expect(statusJsonResult.code).toBe(0);
      const statusJson = asRecord(JSON.parse(statusJsonResult.stdout));
      expect(asRecord(statusJson.card).columnName).toBe("done");
      expect(asRecord(statusJson.card).stage).toBe("spec-review");
      expect(asRecord(statusJson.execution).status).toBe("accepted");
      expect(asRecord(statusJson.selection).id).toBe(selection.id);
      expect(asRecord(statusJson.artifact).sha256).toBe(artifact.sha256);

      const showHuman = await run(["show", "C-1", "--state", state.dir]);
      expect(showHuman.code).toBe(0);
      expect(showHuman.stdout).toContain("Card C-1");
      expect(showHuman.stdout).toContain("stage: spec-review");
      expect(showHuman.stdout).toContain("Executions:");
      expect(showHuman.stdout).toContain("Artifacts:");
      expect(showHuman.stdout).toContain("# Goal");
      expect(showHuman.stdout).toContain("Scores:");
      expect(showHuman.stdout).toContain("Selections:");
      expect(showHuman.stdout).toContain("winner=A");
      expect(showHuman.stdout).toContain("digests=");
      expect(showHuman.stdout).toContain("clarity:");

      // Repeating start after a fresh process is a no-op with the same persisted rows.
      const repeatedStart = await run([
        "start",
        "C-1",
        "--state",
        state.dir,
        "--config",
        CONFIG,
        "--plugins",
        PLUGINS,
      ]);
      expect(repeatedStart.code).toBe(0);
      expect(repeatedStart.stdout).toContain("already recorded");
      const repeatedJson = await run([
        "start",
        "C-1",
        "--state",
        state.dir,
        "--config",
        CONFIG,
        "--plugins",
        PLUGINS,
        "--json",
      ]);
      expect(repeatedJson.code).toBe(0);
      const repeatedView = JSON.parse(repeatedJson.stdout) as Record<string, unknown>;
      expect(repeatedView.idempotent).toBe(true);
      expect(repeatedView.executions).toEqual(view.executions);
      expect(repeatedView.artifacts).toEqual(view.artifacts);
      expect(repeatedView.receipts).toEqual(view.receipts);
      expect(repeatedView.scores).toEqual(view.scores);
      expect(repeatedView.selections).toEqual(view.selections);
      expect(asRecord(repeatedView.card).updatedAt).toBe(viewCard.updatedAt);
      expect(asRecord(repeatedView.card).stage).toBe("spec-review");

      const stopDone = await run(["stop", "C-1", "--state", state.dir]);
      expect(stopDone.code).not.toBe(0);
      expect(stopDone.stderr).toContain("done");
      expect(stopDone.stderr).toContain("cannot be stopped");
      const stillDone = await run(["status", "C-1", "--state", state.dir, "--json"]);
      expect(asRecord(asRecord(JSON.parse(stillDone.stdout)).card).columnName).toBe("done");
    } finally {
      state.cleanup();
    }
  });

  test("stop on a backlog card moves it to blocked/stopped and refuses terminal repeats", async () => {
    const state = tempState();
    try {
      expect((await addCard(state.dir, "C-2", "Stop me")).code).toBe(0);
      const stopped = await run(["stop", "C-2", "--state", state.dir]);
      expect(stopped.code).toBe(0);
      expect(stopped.stdout).toContain("C-2");
      expect(stopped.stdout).toContain("Blocked/stopped");

      const status = await run(["status", "C-2", "--state", state.dir, "--json"]);
      expect(status.code).toBe(0);
      const statusJson = asRecord(JSON.parse(status.stdout));
      expect(asRecord(statusJson.card).columnName).toBe("blocked");
      expect(asRecord(statusJson.card).state).toBe("stopped");
      expect(asRecord(statusJson.card).stage).toBeNull();

      const stopAgain = await run(["stop", "C-2", "--state", state.dir]);
      expect(stopAgain.code).not.toBe(0);
      expect(stopAgain.stderr).toContain("already stopped");
      expect(stopAgain.stderr).toContain("cannot be stopped");

      const startStopped = await run([
        "start",
        "C-2",
        "--state",
        state.dir,
        "--config",
        CONFIG,
        "--plugins",
        PLUGINS,
      ]);
      expect(startStopped.code).not.toBe(0);
      expect(startStopped.stderr).toContain("stopped");
      expect(startStopped.stderr).toContain("cannot be started");

      const statusJsonStopped = await run(["start", "C-2", "--state", state.dir, "--json"]);
      expect(statusJsonStopped.code).not.toBe(0);
    } finally {
      state.cleanup();
    }
  });

  test("blocked decisions persist, stop preserves artifacts and selections", async () => {
    const state = tempState();
    try {
      expect((await addCard(state.dir, "C-4", "Blocked decision")).code).toBe(0);
      const started = await run([
        "start",
        "C-4",
        "--state",
        state.dir,
        "--config",
        "test/fixtures/r1.5/blocked.yaml",
        "--plugins",
        PLUGINS,
      ]);
      expect(started.code).toBe(0);
      expect(started.stdout).toContain("blocked/blocked");
      expect(started.stdout).toContain("winner=none");
      const before = asRecord(
        JSON.parse((await run(["show", "C-4", "--state", state.dir, "--json"])).stdout),
      );
      expect(asRecord(before.card).columnName).toBe("blocked");
      expect(asRecord(before.card).state).toBe("blocked");
      expect(asRecord(before.card).stage).toBe("spec-review");
      expect(asArray(before.selections)).toHaveLength(1);
      expect(asArray(before.artifacts)).toHaveLength(1);
      const beforeSelection = asRecord(asArray(before.selections)[0]);
      expect(beforeSelection.winnerExecution).toBeNull();
      expect(String(beforeSelection.reason)).toContain("blocked:");
      const beforeDigests = asRecord(beforeSelection.digests);
      expect(String(beforeDigests.artifact)).toMatch(/^[0-9a-f]{64}$/);
      expect(String(beforeDigests.rubric)).toMatch(/^[0-9a-f]{64}$/);

      const stopped = await run(["stop", "C-4", "--state", state.dir]);
      expect(stopped.code).toBe(0);
      expect(stopped.stdout).toContain("Blocked/stopped");
      const after = asRecord(
        JSON.parse((await run(["show", "C-4", "--state", state.dir, "--json"])).stdout),
      );
      expect(asRecord(after.card).state).toBe("stopped");
      expect(asRecord(after.card).columnName).toBe("blocked");
      expect(asRecord(after.card).stage).toBe("spec-review");
      expect(asArray(after.artifacts)).toEqual(asArray(before.artifacts));
      expect(asArray(after.selections)).toEqual(asArray(before.selections));
      expect(asArray(after.scores)).toEqual(asArray(before.scores));

      const stopAgain = await run(["stop", "C-4", "--state", state.dir]);
      expect(stopAgain.code).not.toBe(0);
      expect(stopAgain.stderr).toContain("already stopped");
    } finally {
      state.cleanup();
    }
  });
});

describe("CLI fail-closed validation", () => {
  test("bad config, rubric, plugin/persona and enabled_through beyond Spec refuse without mutating the card", async () => {
    const state = tempState();
    try {
      const cases: Array<{ key: string; config: string; message: RegExp }> = [
        { key: "C-B1", config: "beyond-spec.yaml", message: /enables through Plan.*Spec/ },
        { key: "C-B2", config: "missing-persona.yaml", message: /persona.*ghost/ },
        { key: "C-B3", config: "missing-plugin.yaml", message: /plugin.*ghost/ },
        { key: "C-B4", config: "invalid-config.yaml", message: /mystery.*unknown key/ },
        { key: "C-B5", config: "bad-rubric.yaml", message: /rubric.*categories/ },
      ];
      for (const item of cases) {
        expect((await addCard(state.dir, item.key, `Validation ${item.key}`)).code).toBe(0);
        const started = await run([
          "start",
          item.key,
          "--state",
          state.dir,
          "--config",
          `test/fixtures/r1.5/${item.config}`,
          "--plugins",
          PLUGINS,
        ]);
        expect(started.code).not.toBe(0);
        expect(started.stderr).toMatch(item.message);
        const view = asRecord(
          JSON.parse((await run(["show", item.key, "--state", state.dir, "--json"])).stdout),
        );
        expect(asRecord(view.card).columnName).toBe("backlog");
        expect(asRecord(view.card).state).toBe("backlog");
        expect(asRecord(view.card).stage).toBeNull();
        expect(asArray(view.executions)).toEqual([]);
        expect(asArray(view.artifacts)).toEqual([]);
        expect(asArray(view.selections)).toEqual([]);
      }

      const unknownWorkflow = await run([
        "start",
        "C-B1",
        "--state",
        state.dir,
        "--config",
        CONFIG,
        "--plugins",
        PLUGINS,
        "--workflow",
        "missing",
      ]);
      expect(unknownWorkflow.code).not.toBe(0);
      expect(unknownWorkflow.stderr).toContain("unknown workflow");

      const missingPlugins = await run([
        "start",
        "C-B1",
        "--state",
        state.dir,
        "--config",
        CONFIG,
        "--plugins",
        "test/fixtures/r1.5/does-not-exist",
      ]);
      expect(missingPlugins.code).not.toBe(0);
      expect(missingPlugins.stderr).toContain("plugins directory");
    } finally {
      state.cleanup();
    }
  });

  test("a fixture plugin persona is resolved through --plugins and recorded in the receipt", async () => {
    const state = tempState();
    try {
      expect((await addCard(state.dir, "C-FIX", "Fixture plugin card")).code).toBe(0);
      const started = await run([
        "start",
        "C-FIX",
        "--state",
        state.dir,
        "--config",
        "test/fixtures/r1.5/fixture-plugin.yaml",
        "--plugins",
        PLUGINS,
        "--plugins",
        "test/fixtures/r1.5/plugin-fixture",
      ]);
      expect(started.code).toBe(0);
      expect(started.stdout).toContain("C-FIX: done/done");
      const view = asRecord(
        JSON.parse((await run(["show", "C-FIX", "--state", state.dir, "--json"])).stdout),
      );
      const receipts = asArray(view.receipts);
      const producer = receipts.find((entry) => asRecord(entry).status === "succeeded");
      if (producer === undefined) throw new Error("missing producer receipt");
      const payload = asRecord(asRecord(producer).payload);
      const persona = asRecord(payload.persona);
      expect(persona.agent).toBe("plugin-fixture:worker");
      expect(persona.skills_used).toEqual(["plugin-fixture:analysis"]);
    } finally {
      state.cleanup();
    }
  });
});

describe("CLI blind multi-candidate Spec vertical (R2.2)", () => {
  const CONFIG22 = "test/fixtures/r2.2/patrol.yaml";

  test("default runs two blind candidates to one persisted decision", async () => {
    const state = tempState("patrol-r22-cli-");
    try {
      expect((await addCard(state.dir, "MULTI-CLI", "Multi cli")).code).toBe(0);
      const started = await run([
        "start",
        "MULTI-CLI",
        "--state",
        state.dir,
        "--config",
        CONFIG22,
        "--plugins",
        PLUGINS,
      ]);
      expect(started.code).toBe(0);
      expect(started.stdout).toContain("MULTI-CLI: done/done");
      expect(started.stdout).toContain("winner=B");
      const view = asRecord(
        JSON.parse((await run(["show", "MULTI-CLI", "--state", state.dir, "--json"])).stdout),
      );
      const executions = asArray(view.executions).map(asRecord);
      expect(executions.filter((entry) => entry.slot !== "reviewer")).toHaveLength(2);
      const reviewers = executions.filter((entry) => entry.slot === "reviewer");
      expect(reviewers).toHaveLength(2);
      for (const entry of reviewers) {
        expect(String(entry.candidate)).toMatch(/^c-[0-9a-f]{16}$/);
        expect(String(entry.dispatchKey)).toContain(`/spec-review/${String(entry.candidate)}/`);
      }
      const selections = asArray(view.selections).map(asRecord);
      expect(selections).toHaveLength(1);
      expect(String(asRecord(selections[0]).reason)).toMatch(/^winner [AB]: eligible; total /);
      expect(asArray(view.scores)).toHaveLength(4);
    } finally {
      state.cleanup();
    }
  });

  test("fast runs one candidate to one persisted decision", async () => {
    const state = tempState("patrol-r22-cli-");
    try {
      expect((await addCard(state.dir, "FAST-CLI", "Fast cli")).code).toBe(0);
      const started = await run([
        "start",
        "FAST-CLI",
        "--state",
        state.dir,
        "--config",
        CONFIG22,
        "--workflow",
        "fast",
        "--plugins",
        PLUGINS,
      ]);
      expect(started.code).toBe(0);
      expect(started.stdout).toContain("FAST-CLI: review/awaiting-approval");
      const view = asRecord(
        JSON.parse((await run(["show", "FAST-CLI", "--state", state.dir, "--json"])).stdout),
      );
      expect(asRecord(view.card).columnName).toBe("review");
      expect(asRecord(view.card).state).toBe("awaiting-approval");
      expect(asRecord(view.card).stage).toBe("spec-review");
      const executions = asArray(view.executions).map(asRecord);
      expect(executions.filter((entry) => entry.slot !== "reviewer")).toHaveLength(1);
      expect(executions.filter((entry) => entry.slot === "reviewer")).toHaveLength(1);
      expect(asArray(view.selections)).toHaveLength(1);
      expect(asRecord(asArray(view.selections)[0]).winnerExecution).not.toBeNull();
    } finally {
      state.cleanup();
    }
  });
});
