import { fakePatrolConfig } from "./support.ts";
/** A real local git repository and fake service commands exercise deploy and rollback without network. */

import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { deployModule } from "./deploy.ts";
import { firstInstall, manualRollback } from "./install.ts";
import { layout } from "./layout.ts";
import { type Exec, type MachineDeps, moduleHost } from "./machine.ts";
import { launchdView } from "./platform/fake-launchd.ts";

const home = realpathSync(mkdtempSync(join(tmpdir(), "patrol-rehearsal-")));
afterAll(() => rmSync(home, { recursive: true, force: true }));
const origin = (id: string) => join(home, "origin", id);
function git(id: string, ...args: string[]) {
  const result = Bun.spawnSync([
    "git",
    "-C",
    origin(id),
    "-c",
    "user.name=Test",
    "-c",
    "user.email=test@example.com",
    ...args,
  ]);
  if (result.exitCode) throw new Error(result.stderr.toString());
  return result.stdout.toString().trim();
}
function commit(id: string, value: string) {
  writeFileSync(join(origin(id), "sample.txt"), value);
  git(id, "add", ".");
  git(id, "commit", "-qm", "sample");
  return git(id, "rev-parse", "HEAD");
}

test("local repositories install, upgrade and roll back one selected module", async () => {
  for (const id of ["patrol", "tracepatrol"]) {
    mkdirSync(origin(id), { recursive: true });
    git(id, "init", "-qb", "main");
    if (id !== "patrol") {
      const fixture = JSON.parse(readFileSync("contract/module/example.json", "utf8"));
      fixture.id = id;
      writeFileSync(join(origin(id), "patrol.module.json"), JSON.stringify(fixture));
    }
    commit(id, "one");
  }
  const at = layout(home);
  mkdirSync(at.configDir, { recursive: true });
  writeFileSync(at.config, fakePatrolConfig());
  const launchd = launchdView();
  let postgresCreated = false;
  const exec: Exec = async (argv, options) => {
    if (argv[0] !== "git") {
      const line = argv.join(" ");
      const known = launchd(argv);
      if (known) return known;
      if (line.includes("run --detach") && line.includes("patrol-postgres")) postgresCreated = true;
      // A dump leaves its file in the folder the database container shares.
      const dump = /--file \/backups\/(\S+)/.exec(line)?.[1];
      if (dump) {
        mkdirSync(at.backups, { recursive: true });
        writeFileSync(join(at.backups, dump), "dump");
      }
      if (/^(container|docker) inspect patrol-postgres$/.test(line))
        return postgresCreated
          ? {
              code: 0,
              out: JSON.stringify([
                { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
              ]),
              err: "",
            }
          : { code: 1, out: "", err: "not found" };
      return /^(container|docker) (inspect |(?:network|volume) inspect )/.test(line)
        ? { code: 1, out: "", err: "not found" }
        : { code: 0, out: "", err: "" };
    }
    const args = argv.map((arg) =>
      arg.replace(/^https:\/\/github\.com\/patrolworks\/([a-z]+)\.git$/, (_, id: string) => origin(id)),
    );
    if (args.some((arg) => arg.startsWith("https://"))) throw new Error("Network is forbidden in this test");
    const result = Bun.spawnSync(args, { cwd: options?.cwd ?? home });
    return { code: result.exitCode, out: result.stdout.toString(), err: result.stderr.toString() };
  };
  const deps: MachineDeps = {
    layout: at,
    installHead: true,
    exec,
    gitEnv: async () => ({}),
    matrix: () => null,
    gate: async () => null,
    portInUse: async () => false,
    uid: 501,
    platform: "darwin",
  };
  const before = git("tracepatrol", "rev-parse", "HEAD");
  await firstInstall(deps, "/usr/bin/bun", ["tracepatrol"]);
  const after = commit("tracepatrol", "two");
  expect((await deployModule(moduleHost(deps, "tracepatrol"), { sha: after, confirm: true })).code).toBe(0);
  expect(basename(readlinkSync(at.current("tracepatrol")))).toBe(after);
  expect(await manualRollback(deps, "tracepatrol")).toBe(before);
});
