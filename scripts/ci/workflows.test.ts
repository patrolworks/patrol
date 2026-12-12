/**
 * The public workflows of a repository that is published. What is asserted here is what a stranger can do with them:
 * a pull request from a fork runs them with no secret of this repository, on a machine GitHub owns, and reads only
 * what it was given. The private lane — the family's own macOS runner — is kept outside `.github/workflows/` so a
 * published repository has no self-hosted job at all.
 */
import { expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { linuxCase } from "../install-e2e/linux.ts";

const root = join(import.meta.dir, "../..");
const dir = join(root, ".github/workflows");
const read = (path: string): string => readFileSync(path, "utf8");
const workflows = readdirSync(dir)
  .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
  .sort();
const each = workflows.map((name) => ({ name, text: read(join(dir, name)) }));

/** One workflow as YAML, for the questions a text match cannot answer. */
function parsed(text: string): {
  on: Record<string, unknown>;
  jobs: Record<string, { "runs-on"?: unknown; steps?: { uses?: string; with?: Record<string, unknown> }[] }>;
} {
  return Bun.YAML.parse(text) as ReturnType<typeof parsed>;
}

test("the public workflows are the hosted ones, and nothing of the private lane is among them", () => {
  expect(workflows).toEqual(["ci.yml", "install-linux.yml", "main-alert.yml", "release-linux.yml"]);
  for (const { name, text } of each) {
    expect([name, /self-hosted/.test(text)]).toEqual([name, false]);
    expect([name, /runs-on:.*(macos|windows)/i.test(text)]).toEqual([name, false]);
  }
  // Nothing of a private runner is in the tree either: no workflow, no runbook, no registration script.
  for (const gone of [
    ".github/workflows/install-e2e.yml",
    "tooling/private",
    "docs/ci-runners.md",
    "scripts/ci/runners",
  ])
    expect([gone, existsSync(join(root, gone))]).toEqual([gone, false]);
});

test("a fork's pull request needs no secret of this repository", () => {
  for (const { name, text } of each) {
    expect([name, text.includes("pull_request_target")]).toEqual([name, false]);
    // The only secret a workflow may name is the one GitHub gives every run, read-only for a fork.
    for (const secret of [...text.matchAll(/\$\{\{\s*secrets\.([A-Za-z0-9_]+)/g)].map((match) => match[1])) {
      expect([name, secret]).toEqual([name, "GITHUB_TOKEN"]);
    }
  }
});

test("every workflow reads what it was given and nothing else", () => {
  for (const { name, text } of each) {
    const permissions = /permissions:\n((?: {2}[^\n]*\n)+)/.exec(text)?.[1] ?? "";
    expect([name, permissions.includes("contents: read")]).toEqual([name, true]);
    // main-alert is the one that writes, and what it writes is an issue — never a checkout, never a package.
    const writes = permissions
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.endsWith(": write"));
    expect([name, writes]).toEqual([name, name === "main-alert.yml" ? ["issues: write"] : []]);
  }
});

test("the checkout never leaves a credential behind", () => {
  for (const workflow of each) {
    const { jobs } = parsed(workflow.text);
    const checkouts = Object.values(jobs).flatMap((job) =>
      (job.steps ?? []).filter((step) => (step.uses ?? "").startsWith("actions/checkout@")),
    );
    // Every job that checks out has one, and it says so: what is run next may be code from a fork.
    expect([workflow.name, checkouts.length > 0]).toEqual([workflow.name, true]);
    for (const step of checkouts)
      expect([workflow.name, step.with?.["persist-credentials"]]).toEqual([workflow.name, false]);
  }
});

test("every action is pinned to a commit, and the jobs run on a hosted Ubuntu", () => {
  for (const { name, text } of each) {
    for (const action of [...text.matchAll(/uses:\s*(\S+)/g)].map((match) => match[1] ?? ""))
      expect([name, /@[0-9a-f]{40}$/.test(action)]).toEqual([name, true]);
    const { jobs } = parsed(text);
    for (const [id, job] of Object.entries(jobs)) {
      const runsOn = typeof job["runs-on"] === "string" ? job["runs-on"] : "${{ matrix.os }}";
      if (runsOn === "${{ matrix.os }}") continue;
      expect([name, id, runsOn]).toEqual([name, id, "ubuntu-24.04"]);
    }
  }
});

test("a release is validated on both architectures, at the published pins, and can be scoped to cases", () => {
  const release = read(join(dir, "release-linux.yml"));
  expect(parsed(release).on).toHaveProperty("workflow_dispatch");
  expect(release).toContain("      only:");
  // The matrix is computed in a job of its own, because `matrix` does not exist in a job-level `if`: that is what makes
  // `only` a filter of the workflow instead of a hidden switch inside a job.
  expect(release).toContain("matrix: ${{ fromJSON(needs.preflight.outputs.matrix) }}");
  const cases = (only: string) => {
    const workflow = Bun.YAML.parse(release) as {
      jobs: { preflight: { steps: { id?: string; run?: string }[] } };
    };
    const step = workflow.jobs.preflight.steps.find((candidate) => candidate.id === "cases");
    expect(step?.run).toBeDefined();
    const work = mkdtempSync(join(tmpdir(), "patrol-release-cases-"));
    try {
      const output = join(work, "output");
      writeFileSync(output, "");
      const ran = Bun.spawnSync(["bash", "-c", step?.run ?? "exit 1"], {
        env: { PATH: process.env.PATH ?? "", GITHUB_OUTPUT: output, ONLY: only },
      });
      if (ran.exitCode !== 0) throw new Error(ran.stderr.toString().trim() || `preflight exited ${ran.exitCode}`);
      const line = readFileSync(output, "utf8")
        .split("\n")
        .find((entry) => entry.startsWith("matrix="));
      return (JSON.parse((line ?? "matrix={}").slice("matrix=".length)) as { include: Record<string, string>[] })
        .include;
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  };
  const all = cases("");
  expect(all).toHaveLength(10);
  // Each case carries the minutes it measurably needs: `all` installs the base, three modules, removes them and
  // reinstalls each through the installed base, and a fixed fifteen cut it at the last reinstall.
  expect(Object.fromEntries(all.map((entry) => [`${entry.case}:${entry.arch}`, Number(entry.minutes)]))).toEqual({
    "base:x64": 20,
    "base:arm64": 20,
    "omnipatrol:x64": 30,
    "omnipatrol:arm64": 10,
    "tracepatrol:x64": 25,
    "tracepatrol:arm64": 25,
    "contextpatrol:x64": 25,
    "contextpatrol:arm64": 25,
    "all:x64": 45,
    "all:arm64": 10,
  });
  expect(all.map((entry) => [entry.os, entry.case, entry.arch, entry.profile])).toEqual([
    ["ubuntu-24.04", "base", "x64", "full"],
    ["ubuntu-24.04-arm", "base", "arm64", "full"],
    ["ubuntu-24.04", "omnipatrol", "x64", "partial"],
    ["ubuntu-24.04-arm", "omnipatrol", "arm64", "blocked"],
    ["ubuntu-24.04", "tracepatrol", "x64", "full"],
    ["ubuntu-24.04-arm", "tracepatrol", "arm64", "full"],
    ["ubuntu-24.04", "contextpatrol", "x64", "full"],
    ["ubuntu-24.04-arm", "contextpatrol", "arm64", "full"],
    ["ubuntu-24.04", "all", "x64", "partial"],
    ["ubuntu-24.04-arm", "all", "arm64", "blocked"],
  ]);
  // A scoped diagnostic: three cases, their two legs each, and nothing else.
  expect(cases("tracepatrol, omnipatrol,all").map((entry) => `${entry.case}/${entry.arch}`)).toEqual([
    "tracepatrol/x64",
    "tracepatrol/arm64",
    "omnipatrol/x64",
    "omnipatrol/arm64",
    "all/x64",
    "all/arm64",
  ]);
  // One leg of a case: the scoped diagnostic is exactly one job per case, on the architecture asked for.
  expect(cases("tracepatrol:x64,omnipatrol:x64,all:x64").map((entry) => `${entry.case}/${entry.arch}`)).toEqual([
    "tracepatrol/x64",
    "omnipatrol/x64",
    "all/x64",
  ]);
  expect(cases("base:arm64").map((entry) => `${entry.case}/${entry.arch}`)).toEqual(["base/arm64"]);
  expect(() => cases("nope")).toThrow("nope");
  expect(() => cases("base:s390x")).toThrow("not an arch");
  // The pins, and nothing local: a release validation installs what was published.
  expect(release).toContain('PATROL_LINUX_RELEASE: "1"');
  expect(release).not.toContain("PATROL_INSTALL_HEAD");
  expect(release).not.toContain("PATROL_INSTALL_REMOTE_");
  // A partial profile is a diagnosis and never a gate: no input turns one into the other.
  expect(release).not.toContain("allow_partial");
  expect(release).toContain("PATROL_LINUX_HARNESS: fake");
  expect(release).toContain("PATROL_SERVICE_MANAGER: ${{ steps.proof.outputs.manager }}");
  expect(release).toContain("require_systemd:");
  expect(release).toContain("PATROL_LINUX_REQUIRE_MANAGER: ${{ inputs.require_systemd && 'systemd' || '' }}");
  // The case's budget comes from the matrix, and the job sits above it: a diagnosis before and after, and no hour lost
  // to a hung job.
  expect(release).toContain("timeout-minutes: 60");
  expect(release).toContain("timeout-minutes: ${{ matrix.minutes }}");
  expect((release.match(/if: always\(\)/g) ?? []).length).toBeGreaterThanOrEqual(2);
  expect(release).toContain("ps -eo pid,ppid,pgid,sid,etimes,cmd --forest");
  expect(release).toContain("modules.json has no pin for");
  // What a failing step printed is kept for the job, not truncated to a summary: the evidence is the whole output.
  expect(release).toContain("patrol-step-*.log");
  expect(release).toContain("patrol-run.json");
  // The child gets the matrix's minutes less a margin, so the diagnosis has time after it.
  expect(release).toContain("PATROL_LINUX_MINUTES: ${{ matrix.minutes }}");
  // The suite of the release base is a gate of its own, once per architecture, and an install may skip it only for the
  // tree that job proved.
  expect(release).toContain("name: check (${{ matrix.os }})");
  expect(release).toContain("PATROL_CHECK_PROVEN_TREE: ${{ needs.check.outputs.tree }}");
  expect(release).toContain("git rev-parse HEAD^{tree}");
  expect(release).toContain("needs: [preflight, check, release]");
  expect(release).toContain('[ "$CHECK" = success ]');
  expect(release).toContain("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02");
  // A scoped dispatch is a diagnostic: the summary names the scope and says it is not a gate.
  expect(release).toContain("ONLY: ${{ inputs.only }}");
  expect(release).toContain("partial dispatch (only=${ONLY}) - not a release gate");
  // The cases the matrix calls a diagnosis are named in the summary, so a green run is never read as support for them.
  expect(release).toContain('select(.profile != "full")');
  expect(release).toContain("diagnostic: \\(.case) (\\(.arch)) - \\(.profile)");
});

test("an install case is open to every module now that the module repositories are public", () => {
  const install = read(join(dir, "install-linux.yml"));
  // One list of cases: the entry the workflow computes and the modules the script accepts, pair for pair.
  const cases: [string, string][] = [
    ["base", ""],
    ["omnipatrol", "omnipatrol"],
    ["tracepatrol", "tracepatrol"],
    ["contextpatrol", "contextpatrol"],
    ["all", "omnipatrol,tracepatrol,contextpatrol"],
  ];
  for (const [name, modules] of cases) {
    expect([name, linuxCase(name, modules).modules.join(",")]).toEqual([name, modules]);
    expect([name, install.includes(`printf '{"name":"${name}","modules":"${modules}"}'`)]).toEqual([name, true]);
  }
  expect(install).toContain("PATROL_SERVICE_MANAGER: ${{ needs.platform.outputs.manager }}");
  // The matrix is computed where a name this workflow does not have fails the step instead of vanishing.
  expect(install).toContain("is not a case of this workflow");
  expect(install).not.toContain("PATROL_CI_APP");
});

test("a module caller reuses the public install workflow at an immutable revision", () => {
  const install = read(join(dir, "install-linux.yml"));
  const parsedInstall = parsed(install).on as { workflow_call?: { inputs?: Record<string, unknown> } };
  expect(parsedInstall.workflow_call?.inputs).toHaveProperty("cases");
  expect(parsedInstall.workflow_call?.inputs).toHaveProperty("patrol_repository");
  expect(parsedInstall.workflow_call?.inputs).toHaveProperty("patrol_ref");
  for (const module of ["omnipatrol", "tracepatrol", "contextpatrol"])
    expect(parsedInstall.workflow_call?.inputs).toHaveProperty(module);
  // The caller repo is checked out at the pull request head; Patrol is checked out at the pinned source revision.
  expect(install).toContain("github.event.pull_request.head.sha");
  expect(install).toContain("module-src");
  expect(install).toContain("patrol-src");
  expect(install).toContain("scripts/install-e2e/module-caller.ts");
  expect(install).not.toContain("secrets.");
  expect(install).not.toContain("PATROL_CI_APP");
});

test("the caller mode is decided by inputs, never by the caller's event name", () => {
  const install = read(join(dir, "install-linux.yml"));
  // In a reusable workflow `github` belongs to the caller: a pull request still says `pull_request`.
  expect(install).not.toContain("github.event_name");
  expect(install).toContain("mode=standalone");
  expect(install).toContain("mode=caller");
  expect(install).toContain("needs.preflight.outputs.mode == 'caller'");
  expect(install).toContain("needs.preflight.outputs.mode != 'caller'");
  expect(install).toContain("patrol_ref must be a 40-character commit SHA");
  expect(install).toContain("only the case's own SHA input may be set");
});

test("the alert follows the workflows that exist", () => {
  const alert = parsed(read(join(dir, "main-alert.yml")));
  const run = alert.on.workflow_run as { workflows?: string[] };
  expect(run.workflows).toEqual(["ci", "install-linux"]);
  for (const name of run.workflows ?? []) expect([name, existsSync(join(dir, `${name}.yml`))]).toEqual([name, true]);
});
