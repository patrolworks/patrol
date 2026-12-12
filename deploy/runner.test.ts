import { afterEach, describe, expect, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type RunnerDeps, runPending } from "./runner.ts";

const SHA = "a".repeat(40);
const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

type Call = { argv: string[]; env: Record<string, string> };

function world(codes: Record<string, number> = {}, out = "installed\n") {
  const stateDir = mkdtempSync(join(tmpdir(), "patrol-runner-"));
  made.push(stateDir);
  const calls: Call[] = [];
  const deps: RunnerDeps = {
    stateDir,
    command: (repo) => (repo === "o/r" ? ["deploy-r", "now"] : null),
    run: async (argv, env) => {
      calls.push({ argv, env });
      return { code: codes[env.PATROL_CARD ?? ""] ?? 0, out };
    },
    log: () => {},
  };
  return { stateDir, calls, deps };
}

const dir = (stateDir: string, name: string) => join(stateDir, "deploy", name);
const list = (stateDir: string, name: string) =>
  existsSync(dir(stateDir, name)) ? readdirSync(dir(stateDir, name)).sort() : [];
const result = (stateDir: string, id: string) =>
  JSON.parse(readFileSync(join(dir(stateDir, "results"), `${id}.json`), "utf8"));

function ask(stateDir: string, name: string, id: string, extra: Record<string, unknown> = {}, at = 1000) {
  mkdirSync(dir(stateDir, name), { recursive: true });
  const request = { id, repo: "o/r", issue: 1, card: `P-${id}`, sha: SHA, confirm: false, by: "alice", ...extra };
  const path = join(dir(stateDir, name), `${id}.json`);
  writeFileSync(path, JSON.stringify(request));
  utimesSync(path, at, at);
}

describe("the deploy runner", () => {
  test("runs the configured command, oldest first, and ignores any command in the request", async () => {
    const w = world();
    ask(w.stateDir, "requests", "b", { command: ["rm", "-rf"] }, 1000);
    ask(w.stateDir, "requests", "a", { confirm: true }, 2000);
    expect(await runPending(w.deps)).toBe(2);
    expect(w.calls.map((c) => c.argv)).toEqual([
      ["deploy-r", "now"],
      ["deploy-r", "now"],
    ]);
    expect(w.calls.map((c) => c.env)).toEqual([
      { PATROL_REPO: "o/r", PATROL_SHA: SHA, PATROL_CARD: "P-b", PATROL_CONFIRM: "" },
      { PATROL_REPO: "o/r", PATROL_SHA: SHA, PATROL_CARD: "P-a", PATROL_CONFIRM: "1" },
    ]);
    expect(list(w.stateDir, "requests")).toEqual([]);
    expect(list(w.stateDir, "running")).toEqual([]);
  });

  test("the exit code is the answer, and the end of the output its words", async () => {
    const w = world({ "P-b": 3, "P-c": 1 }, `${"x".repeat(9000)}END\n`);
    for (const [at, id] of ["a", "b", "c"].entries()) ask(w.stateDir, "requests", id, {}, 1000 + at);
    await runPending(w.deps);
    expect(["a", "b", "c"].map((id) => result(w.stateDir, id).status)).toEqual(["ok", "confirm", "failed"]);
    expect(result(w.stateDir, "a")).toMatchObject({ id: "a", card: "P-a" });
    expect(result(w.stateDir, "a").message).toHaveLength(4000);
    expect(result(w.stateDir, "a").message.endsWith("END")).toBe(true);
  });

  test("a repository with no command, or a command that cannot start, is a failure that says so", async () => {
    const w = world();
    ask(w.stateDir, "requests", "a", { repo: "o/other" });
    await runPending(w.deps);
    expect(result(w.stateDir, "a")).toMatchObject({ status: "failed", message: "no deploy is configured for o/other" });
    ask(w.stateDir, "requests", "b");
    w.deps.run = async () => {
      throw new Error("not found: deploy-r");
    };
    await runPending(w.deps);
    expect(result(w.stateDir, "b")).toMatchObject({ status: "failed", message: "not found: deploy-r" });
  });

  test("a request it refuses is kept aside and answered as a failure, so its card is not left waiting", async () => {
    const w = world();
    ask(w.stateDir, "requests", "dep:P-2:9", { card: "P-2" });
    expect(await runPending(w.deps)).toBe(0);
    expect(w.calls).toEqual([]);
    expect(list(w.stateDir, "bad")).toEqual(["dep:P-2:9.json"]);
    expect(result(w.stateDir, "dep-P-2-9")).toMatchObject({ id: "dep-P-2-9", card: "P-2", status: "failed" });
    expect(result(w.stateDir, "dep-P-2-9").message).toContain("refused");
  });

  test("one that names no card is only kept aside", async () => {
    const w = world();
    ask(w.stateDir, "requests", "a", { card: "../x" });
    await runPending(w.deps);
    expect(list(w.stateDir, "bad")).toEqual(["a.json"]);
    expect(list(w.stateDir, "results")).toEqual([]);
  });

  test("one that a dead runner had started is reported as interrupted and not run again", async () => {
    const w = world();
    ask(w.stateDir, "running", "a");
    await runPending(w.deps);
    expect(w.calls).toEqual([]);
    expect(result(w.stateDir, "a").status).toBe("failed");
    expect(result(w.stateDir, "a").message).toContain("interrupted");
    expect(list(w.stateDir, "running")).toEqual([]);
  });

  test("an interrupted or killed deploy is handed back to be tidied up; one that ended by itself is not", async () => {
    const w = world({ "P-b": 143, "P-c": 1 });
    const tidied: string[] = [];
    w.deps.interrupted = async (repo) => {
      tidied.push(repo);
    };
    ask(w.stateDir, "running", "a");
    ask(w.stateDir, "requests", "b", {}, 1000);
    ask(w.stateDir, "requests", "c", {}, 2000);
    await runPending(w.deps);
    expect(tidied).toEqual(["o/r", "o/r"]);
    expect(result(w.stateDir, "b").status).toBe("failed");
  });

  test("while another runner is alive nothing is touched", async () => {
    const w = world();
    ask(w.stateDir, "running", "a");
    ask(w.stateDir, "requests", "b");
    writeFileSync(join(w.stateDir, "deploy", "lock"), String(process.pid));
    expect(await runPending(w.deps)).toBe(0);
    expect(list(w.stateDir, "running")).toEqual(["a.json"]);
    expect(w.calls).toEqual([]);
  });

  test("a request that cannot be trusted is set aside and the others go on", async () => {
    const w = world();
    mkdirSync(dir(w.stateDir, "requests"), { recursive: true });
    writeFileSync(join(dir(w.stateDir, "requests"), "junk.json"), "{");
    ask(w.stateDir, "requests", "evil", { sha: "main; rm -rf /" });
    ask(w.stateDir, "requests", "good");
    await runPending(w.deps);
    expect(list(w.stateDir, "bad")).toEqual(["evil.json", "junk.json"]);
    expect(w.calls.map((c) => c.env.PATROL_CARD)).toEqual(["P-good"]);
  });
});
