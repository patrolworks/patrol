#!/usr/bin/env bun
/**
 * install [module...] | remove <module> [--purge --confirm] | status | rollback <module> | run-pending | boot | deploy
 * Run the ones that need credentials through `deploy.sh`.
 */
import { readFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { join } from "node:path";
import { boot } from "./boot.ts";
import { checkProven } from "./check-proven.ts";
import { parseConfig } from "./config.ts";
import { dbMain } from "./db.ts";
import { deployModule } from "./deploy.ts";
import { doctor } from "./doctor.ts";
import { type GateApi, gate } from "./gate.ts";
import { githubSource } from "./github-source.ts";
import { firstInstall, manualRollback, removeModule, repository, rotateModule } from "./install.ts";
import { installedIds } from "./installed.ts";
import { type Layout, layout } from "./layout.ts";
import { type Exec, type MachineDeps, moduleHost, readInstalled } from "./machine.ts";
import { loadModules, matrixProblem } from "./matrix.ts";
import { MODULES, type Module } from "./plan.ts";
import { releaseLock } from "./release.ts";
import { resumeAfterInterruption } from "./resume.ts";
import { runPending } from "./runner.ts";
import { setup } from "./setup.ts";
import { status } from "./status.ts";

const at: Layout = layout(homedir());
const uid = process.getuid?.() ?? 501;
const base = {
  HOME: homedir(),
  USER: userInfo().username,
  PATH: `${join(process.execPath, "..")}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`,
  LC_ALL: "en_US.UTF-8",
};

/** Nothing of this process's environment goes on: what is run may be code that was just merged. */
const exec: Exec = async (argv, options = {}) => {
  const program = argv[0] === "bun" ? process.execPath : (argv[0] as string);
  const child = Bun.spawn([program, ...argv.slice(1)], {
    cwd: options.cwd ?? homedir(),
    env: { ...base, ...options.env },
    stdin: options.stdin === undefined ? "ignore" : new TextEncoder().encode(options.stdin),
    stdout: "pipe",
    stderr: "pipe",
    timeout: options.timeout ?? 60 * 60 * 1000,
  });
  const [out, err, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { code, out, err };
};

/** The configuration the deploy runs with: the state folder, the operators and the checks of each repository. */
const config = () => parseConfig(readFileSync(at.config, "utf8"), homedir());
const moduleOf = (repo: string | undefined): Module | null =>
  MODULES.find((module) => repository(module) === repo) ?? null;

/** The one door to GitHub: the App when this installation has one, and anonymous reads when it is public. */
const github = githubSource(process.env);

function gateApi(repo: string): GateApi {
  const get = (path: string) => github.reader().get(`/repos/${repo}${path}`);
  type Pull = { number: number; merge_commit_sha: string | null; head: { sha: string } };
  return {
    async pullsOf(sha) {
      const rows = (await get(`/commits/${sha}/pulls`)) as Pull[];
      return rows.map((row) => ({
        number: row.number,
        merge_commit_sha: row.merge_commit_sha,
        head_sha: row.head.sha,
      }));
    },
    async mergedBy(number) {
      const pull = (await get(`/pulls/${number}`)) as { merged: boolean; merged_by: { login: string } | null };
      return pull.merged ? (pull.merged_by?.login ?? null) : null;
    },
    async checksOf(sha) {
      const body = (await get(`/commits/${sha}/check-runs?per_page=100`)) as {
        check_runs?: { name: string; conclusion: string | null }[];
      };
      return body.check_runs ?? [];
    },
  };
}

function deps(): MachineDeps {
  return {
    layout: at,
    installHead: process.env.PATROL_INSTALL_HEAD === "1",
    exec,
    gitEnv: () => github.gitEnv(),
    githubApp: () => github.access().mode === "app",
    checkProven: (tree) => checkProven(exec, tree),
    matrix: (module, checkout) =>
      matrixProblem(module, checkout, loadModules(join(import.meta.dir, "..", "modules.json"))),
    async gate(module, commits) {
      const repo = repository(module);
      const now = config();
      return gate(commits, gateApi(repo), now.operators(repo), now.requiredChecks(repo));
    },
    log: (line) => console.log(line),
    uid,
  };
}

const USAGE =
  "usage: deploy.sh install [<module>...] | remove <module> [--purge --confirm] | rotate <module> | status | setup [--check] | doctor | rollback <module> | run-pending | boot | deploy | release-lock | db ... (development: PATROL_INSTALL_HEAD=1 installs from main)";

async function main(args: string[]): Promise<number> {
  const [command, argument] = args;
  if (command === "db") return dbMain(args.slice(1));
  // setup and doctor: a block of their own, so the merge with another change to this file never meets them.
  if (command === "setup") {
    const flags = args.slice(1);
    if (flags.some((flag) => flag !== "--check")) throw new Error(USAGE);
    const run = await setup(deps(), {
      check: flags.includes("--check"),
      bun: process.execPath,
      log: (line) => console.log(line),
    });
    return run.code;
  }
  if (command === "doctor") {
    const run = await doctor(deps());
    for (const line of run.lines) console.log(line);
    return run.code;
  }
  if (command === "release-lock") {
    const installed: Record<string, string> = {};
    for (const id of installedIds(at)) {
      const state = readInstalled(at.installed(id));
      if (state) installed[id] = state.sha;
    }
    releaseLock(join(import.meta.dir, "..", "modules.json"), installed);
    return 0;
  }
  if (command === "install") {
    await firstInstall(deps(), process.execPath, args.slice(1));
    console.log("installed");
    return 0;
  }
  if (command === "remove" && argument) {
    const flags = args.slice(2);
    if (flags.some((flag) => flag !== "--purge" && flag !== "--confirm")) throw new Error(USAGE);
    await removeModule(deps(), argument, { purge: flags.includes("--purge"), confirm: flags.includes("--confirm") });
    console.log(`${argument} removed`);
    return 0;
  }
  if (command === "rotate" && argument) {
    await rotateModule(deps(), argument);
    console.log(`${argument} rotated`);
    return 0;
  }
  if (command === "rollback" && (MODULES as readonly string[]).includes(argument ?? "")) {
    console.log(`back on ${await manualRollback(deps(), argument as Module)}`);
    return 0;
  }
  if (command === "status") {
    for (const line of await status(deps())) console.log(line);
    return 0;
  }
  if (command === "boot") {
    await boot(deps(), console);
    return 0;
  }
  if (command === "run-pending") {
    const now = config();
    await runPending({
      stateDir: now.stateDir,
      command: (repo) => now.deploy(repo),
      run: async (argv, env) => {
        // A deploy may wait for a build to end before it starts.
        const done = await exec(argv, { env, timeout: 5 * 60 * 60 * 1000 });
        if (done.err) console.error(done.err);
        return { code: done.code, out: done.out || done.err };
      },
      log: (line) => console.log(line),
      async interrupted(repo) {
        const module = moduleOf(repo);
        if (module) await resumeAfterInterruption(deps(), module);
      },
    });
    return 0;
  }
  if (command === "deploy") {
    const { PATROL_REPO, PATROL_SHA, PATROL_CONFIRM } = process.env;
    const module = moduleOf(PATROL_REPO);
    if (!module || !PATROL_SHA) {
      console.log(`this deploys ${MODULES.map((name) => repository(name)).join(", ")} only`);
      return 1;
    }
    const done = await deployModule(moduleHost(deps(), module), { sha: PATROL_SHA, confirm: PATROL_CONFIRM === "1" });
    console.log(done.message);
    return done.code;
  }
  console.error(USAGE);
  return 2;
}

process.exit(
  await main(process.argv.slice(2)).catch((error: Error) => {
    console.log(error.message);
    return 1;
  }),
);
