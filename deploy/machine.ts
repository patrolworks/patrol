/** The machine port: all subprocesses go through an executor with a minimal environment. */
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { readManifest } from "../contract/module/manifest.ts";
import { configureRelease } from "./configure.ts";
import { backupModule, scrubSecret, withTestDatabase } from "./databases.ts";
import type { DeployHost } from "./deploy.ts";
import { gitRead } from "./git-retry.ts";
import type { Layout } from "./layout.ts";
import { installedPort, unitsFor } from "./lifecycle.ts";
import { moduleRuntime } from "./module-runtime.ts";
import { installedPairModules, pairModules } from "./pairing.ts";
import type { Module } from "./plan.ts";
import { serviceManager, serviceName, serviceRef } from "./platform/host.ts";
import type { PortProbe } from "./postgres.ts";

export type Exec = (
  argv: string[],
  options?: { cwd?: string; env?: Record<string, string>; timeout?: number; stdin?: string },
) => Promise<{ code: number; out: string; err: string }>;
export type MachineDeps = {
  layout: Layout;
  exec: Exec;
  gitEnv(): Promise<Record<string, string>>;
  gate(module: Module, commits: string[]): Promise<string | null>;
  matrix(module: Module, checkout: string): string | null;
  uid: number;
  platform?: string;
  portInUse?: PortProbe;
  /** The wall clock and the pause of a wait: the real ones, or a test's own. */
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  log?: (line: string) => void;
  installHead?: boolean;
  releaseRegistry?: unknown;
  /**
   * Whether the suite of this tree was already proved, by the `check` job of this run: a boolean of the whole environment,
   * and a tree that must match. Anything else — a missing variable, a different tree, an error — means the check runs.
   */
  checkProven?: (tree: string) => Promise<boolean>;
  /** Whether this installation has the App: a public one reads the public repositories anonymously. */
  githubApp?: () => boolean;
  /** Where a module's repository is cloned and fetched from: `github.com` on a machine, a disposable mirror in a test. */
  remoteOf?: (module: Module) => string;
};
export type Installed = {
  sha: string;
  previous: string | null;
  url?: string;
  attention?: "drained";
  ports?: import("./ports.ts").PortRecord;
};
export const readInstalled = (path: string): Installed | null =>
  existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as Installed) : null;
export function writeInstalled(path: string, value: Installed): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const previous = readInstalled(path);
  const next = value.ports === undefined && previous?.ports ? { ...value, ports: previous.ports } : value;
  writeFileSync(`${path}.tmp`, JSON.stringify(next), { mode: 0o600 });
  renameSync(`${path}.tmp`, path);
}
export function point(link: string, to: string): void {
  mkdirSync(dirname(link), { recursive: true, mode: 0o700 });
  rmSync(`${link}.tmp`, { force: true });
  symlinkSync(to, `${link}.tmp`);
  renameSync(`${link}.tmp`, link);
}
/**
 * A step that is allowed to be long — a dependency install, the suite, a build — and whose whole output is what a
 * failure has to show: `must` keeps the last 1500 characters in its message, which throws away the other tests of a
 * failed `bun run check`. Everything is printed, and the message keeps its short tail. A caller that knows a secret in
 * the step's environment passes `redact`: the output is masked before it is printed, not only in the message.
 */
export async function mustShown(
  exec: Exec,
  argv: string[],
  options?: Parameters<Exec>[1] & { redact?: (text: string) => string },
): Promise<string> {
  const { redact = (text: string) => text, ...runOptions } = options ?? {};
  const result = await exec(argv, runOptions);
  const out = redact(result.out);
  const err = redact(result.err);
  if (result.code !== 0) {
    console.log(`== ${argv.join(" ")} failed (exit ${result.code}); the whole output follows\n${out}`);
    if (err !== "") console.log(err);
    console.log(`== ${argv.join(" ")}: end of the output`);
    throw new Error(`${argv[0]} failed: ${`${out}\n${err}`.trim().slice(-1500)}`);
  }
  return out;
}

/** The tree a checkout carries: what `git rev-parse HEAD^{tree}` answers, or an empty string when git cannot. */
export async function treeOf(exec: Exec, tree: string): Promise<string> {
  const result = await exec(["git", "-C", tree, "rev-parse", "HEAD^{tree}"]);
  return result.code === 0 ? result.out.trim() : "";
}

export async function must(exec: Exec, argv: string[], options?: Parameters<Exec>[1]): Promise<string> {
  const result = await exec(argv, options);
  if (result.code !== 0) throw new Error(`${argv[0]} failed: ${`${result.out}\n${result.err}`.trim().slice(-1500)}`);
  return result.out;
}

export function moduleHost(deps: MachineDeps, module: Module): DeployHost {
  const { layout: at, exec } = deps;
  const release = (sha: string) => join(at.releases, module, sha);
  const link = at.current(module);
  const manager = serviceManager(deps);
  const state = readInstalled(at.installed(module));
  const port = module !== "patrol" && state ? installedPort(state.url) : undefined;
  const runtime = moduleRuntime(at, exec, manager, module, deps.log, port);
  let before: string | null = null;
  let drainTree: string | null = null;
  let attempted: string | null = null;
  /** A network read of the mirror, retried while GitHub refuses it; the rest of the git calls are local. */
  const git = async (...args: string[]) =>
    must(exec, ["git", "--git-dir", at.mirror(module), ...args], { env: await deps.gitEnv() });
  const fetch = async (args: string[]) =>
    gitRead({ exec, ...(deps.sleep ? { sleep: deps.sleep } : {}) }, ["git", "--git-dir", at.mirror(module), ...args], {
      env: await deps.gitEnv(),
    });
  const lines = (value: string) => value.split("\n").filter(Boolean);
  const manifest = (tree: string) => {
    const result = readManifest(tree);
    if (result.id !== module) throw new Error(`Manifest id does not match ${module}`);
    return result;
  };
  return {
    module,
    installed: () => readInstalled(at.installed(module))?.sha ?? null,
    async target() {
      await fetch(["fetch", "--prune", "origin"]);
      return (await git("rev-parse", "refs/heads/main")).trim();
    },
    async contains(of, sha) {
      return (await exec(["git", "--git-dir", at.mirror(module), "merge-base", "--is-ancestor", sha, of])).code === 0;
    },
    commits: async (from, to) => lines(await git("rev-list", "--first-parent", "--reverse", `${from}..${to}`)),
    changed: async (from, to) => lines(await git("diff", "--name-only", from, to)),
    gate: (commits) => deps.gate(module, commits),
    busy: async () => false,
    async prepare(sha) {
      const tree = release(sha);
      mkdirSync(dirname(tree), { recursive: true, mode: 0o700 });
      const existed = existsSync(tree);
      try {
        if (existed) {
          const head = (await must(exec, ["git", "-C", tree, "rev-parse", "HEAD"])).trim();
          if (head !== sha) throw new Error(`Unexpected release contents for ${module}`);
        } else {
          await must(exec, ["git", "clone", "--quiet", "--no-checkout", at.mirror(module), tree]);
          await must(exec, ["git", "-C", tree, "checkout", "--quiet", "--detach", sha]);
        }
        const problem = deps.matrix(module, tree);
        if (problem) throw new Error(problem);
        if (module !== "patrol") manifest(tree);
        await mustShown(exec, ["bun", "install", "--frozen-lockfile"], { cwd: tree });
        const proved = (await deps.checkProven?.(tree).catch(() => false)) === true;
        if (proved) {
          // Said out loud: a skipped check is a claim, and the claim is a tree another job of this run proved.
          console.log(`check skipped: tree ${await treeOf(exec, tree)} is proven by the check job of this run`);
        } else {
          await withTestDatabase(deps, async (url) => {
            await mustShown(exec, ["bun", "run", "check"], {
              cwd: tree,
              env: { PATROL_TEST_POSTGRES_URL: url },
              redact: (text) => scrubSecret(text, url),
            });
          });
        }
        if (module === "patrol") await mustShown(exec, ["bun", "run", "--cwd", "apps/shell", "build"], { cwd: tree });
      } catch (error) {
        if (!existed) rmSync(tree, { recursive: true, force: true });
        throw error;
      }
    },
    async drain(on) {
      if (module === "patrol") return;
      if (on) drainTree = existsSync(link) ? readlinkSync(link) : null;
      if (drainTree) await runtime.drain(drainTree, on);
    },
    idle: async () => {},
    async backup() {
      if (module === "patrol") return;
      // The module's own state first, then its database: the deploy copies every module's database the same way, so a
      // change of schema never runs without a way back.
      await runtime.backup(link);
      if (manifest(link).database === "postgres") await backupModule(deps, module);
    },
    async install(sha) {
      before = existsSync(link) ? readlinkSync(link) : null;
      attempted = release(sha);
      const oldOffers = module !== "patrol" && before ? (manifest(before).offers ?? []).map((offer) => offer.name) : [];
      if (module !== "patrol") {
        if (!state?.url) throw new Error(`Missing address for ${module}`);
        await pairModules(
          deps,
          installedPairModules(deps, { manifest: manifest(attempted), tree: attempted, url: state.url }),
          { only: module, forceConsumer: module, skipRestart: module },
        );
        if (!manifest(attempted).uses?.length) await configureRelease(deps, attempted, state.url);
        await runtime.upgrade(attempted);
      }
      point(link, attempted);
      if (module !== "patrol")
        await pairModules(deps, installedPairModules(deps), {
          forceProvider: module,
          exclude: module,
          affected: [...new Set([...oldOffers, ...(manifest(attempted).offers ?? []).map((offer) => offer.name)])],
        });
      if (module === "patrol") {
        const shellUnit = serviceRef(serviceName(deps.layout, "shell"));
        if (manager.installed(shellUnit)) await manager.restart(shellUnit);
      }
    },
    async verify() {
      if (module !== "patrol") await runtime.verify(link);
    },
    async revert() {
      if (module !== "patrol" && attempted) await runtime.rollback(attempted);
      if (!before) throw new Error("Previous release is unavailable");
      point(link, before);
      if (module === "patrol") {
        const shellUnit = serviceRef(serviceName(deps.layout, "shell"));
        if (manager.installed(shellUnit)) await manager.restart(shellUnit);
      } else {
        for (const unit of unitsFor(at, before, manifest(before), port)) await manager.install(unit);
      }
    },
    markAttention(value) {
      const state = readInstalled(at.installed(module));
      if (state) writeInstalled(at.installed(module), { ...state, attention: value });
    },
    record(sha) {
      const was = readInstalled(at.installed(module));
      writeInstalled(at.installed(module), { sha, previous: was?.sha ?? null, ...(was?.url ? { url: was.url } : {}) });
    },
  };
}
