/**
 * The public install lane: what a pull request from a fork runs, on a machine GitHub owns, with no secret of this
 * repository. The preflight's matrix is executed here as the runner would, so a case that does not exist and a case
 * quietly dropped are both refused.
 */
import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const text = readFileSync(join(import.meta.dir, "../../.github/workflows/install-linux.yml"), "utf8");

/** Runs the preflight step that computes the matrix, as the runner would, and returns what it wrote. */
function casesFor(asked: string): { include: { name: string; modules: string }[] } {
  const workflow = Bun.YAML.parse(text) as {
    jobs: { preflight: { steps: { id?: string; run?: string }[] } };
  };
  const step = workflow.jobs.preflight.steps.find((candidate) => candidate.id === "cases");
  expect(step?.run).toBeDefined();
  const dir = mkdtempSync(join(tmpdir(), "patrol-cases-"));
  try {
    const output = join(dir, "output");
    writeFileSync(output, "");
    const ran = Bun.spawnSync(["bash", "-c", step?.run ?? "exit 1"], {
      env: { PATH: process.env.PATH ?? "", GITHUB_OUTPUT: output, ASKED: asked },
    });
    // A name the preflight does not know is a refusal of the whole step, never a case quietly dropped.
    if (ran.exitCode !== 0) throw new Error(ran.stderr.toString().trim() || `the preflight exited ${ran.exitCode}`);
    const line = readFileSync(output, "utf8")
      .split("\n")
      .find((entry) => entry.startsWith("matrix="));
    return JSON.parse((line ?? "matrix={}").slice("matrix=".length));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const names = (asked: string) => casesFor(asked).include.map((entry) => entry.name);

test("every case is open, because the module repositories are public too", () => {
  // `matrix` does not exist in a job-level `if`, so the matrix is an output of a job of its own.
  expect(text).toContain("matrix: ${{ fromJSON(needs.preflight.outputs.matrix) }}");
  // The cases share the fixed names of one installation, so they never overlap.
  expect(text).toContain("max-parallel: 1");
  expect(text).not.toContain("matrix.modules ==");
  // Nothing gates a case on a variable of the repository: there is no secret and no module left to open.
  expect(text).not.toContain("PATROL_E2E_MODULES");
  expect(casesFor("").include).toEqual([
    { name: "base", modules: "" },
    { name: "omnipatrol", modules: "omnipatrol" },
    { name: "tracepatrol", modules: "tracepatrol" },
    { name: "contextpatrol", modules: "contextpatrol" },
    { name: "all", modules: "omnipatrol,tracepatrol,contextpatrol" },
  ]);
});

test("a name this workflow does not have fails the step, and a list keeps the order it was asked in", () => {
  expect(casesFor("tracepatrol").include).toEqual([{ name: "tracepatrol", modules: "tracepatrol" }]);
  expect(casesFor("base, all").include.map((entry) => entry.name)).toEqual(["base", "all"]);
  expect(names("contextpatrol,base")).toEqual(["contextpatrol", "base"]);
  // A list written by hand carries spaces and repeated names; neither is a case.
  expect(names("base,base")).toEqual(["base"]);
  expect(names("base,")).toEqual(["base"]);
  expect(() => casesFor("nope")).toThrow("nope");
  expect(() => casesFor("base,nope")).toThrow("nope");
  expect(() => casesFor("Base")).toThrow("Base");
  // A list of separators only asks for nothing, and an empty matrix is a workflow the platform refuses.
  expect(() => casesFor(" , ")).toThrow("no case was asked for");
});

test("the lane names no secret, keeps no credential, and runs where GitHub owns the machine", () => {
  expect(text).not.toContain("secrets.");
  expect(text).not.toContain("self-hosted");
  expect(text).not.toMatch(/runs-on:.*(macos|windows)/i);
  expect(text).toContain("persist-credentials: false");
  expect(text).toContain("permissions:\n  contents: read\n");
  expect(text).not.toContain("pull_request_target");
  for (const action of [...text.matchAll(/uses:\s*(\S+)/g)].map((match) => match[1] ?? ""))
    expect(action).toMatch(/@[0-9a-f]{40}$/);
  for (const line of [...text.matchAll(/^\s+runs-on: (.*)$/gm)]) expect(line[1]?.trim()).toBe("ubuntu-24.04");
});

test("the manager the platform job earns is what the install runs on", () => {
  expect(text).toContain("bun scripts/install-e2e/runner.ts");
  expect(text).toContain("manager: ${{ steps.proof.outputs.manager }}");
  expect(text).toContain("PATROL_SERVICE_MANAGER: ${{ needs.platform.outputs.manager }}");
  // One case at a time, and the engine is described whether the case passed or not.
  expect(text).toContain("if: always()");
  expect(text).toContain("docker ps -a");
});
