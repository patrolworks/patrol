#!/usr/bin/env bun
/**
 * A module pull request in a real install, without a private runner: the caller checks out the module at the pull
 * request head and Patrol at the public source revision, and this script turns both into local bare remotes, pins the
 * base and the module in `modules.json`, and runs the same Linux install plan as the standalone workflow.
 *
 * Nothing is resolved from a moving head: the base is the caller's `patrol_ref`, the module is the pull request SHA,
 * and every other pin in the registry is left exactly as it was found. No secret is read or written.
 */
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { linuxCase } from "./linux.ts";

const SHA = /^[0-9a-f]{40}$/;

export type Registry = {
  release?: { modules?: Record<string, { sha?: string } | undefined> };
  [key: string]: unknown;
};

/** What a module's caller names: the revision of the reusable workflow, and the Patrol revision it asks for. */
export function callerRefs(text: string): { uses: string | null; patrolRef: string | null } {
  const uses = /uses:\s*[^\s@]+@([0-9a-f]{40})/.exec(text)?.[1] ?? null;
  const patrolRef = /patrol_ref:\s*([0-9a-f]{40})/.exec(text)?.[1] ?? null;
  return { uses, patrolRef };
}

/**
 * Why a caller cannot be run, or null. The reusable workflow is fetched at the revision of `uses:`; `patrol_ref` names
 * the Patrol the install then checks out. When they disagree, the job fetches the workflow from one commit and installs
 * another — and a revision that no longer exists is a 422 before any step. Both must be the revision the module's lock
 * was synced from.
 */
export function callerProblem(text: string, lockRevision?: string): string | null {
  const { uses, patrolRef } = callerRefs(text);
  if (uses === null) return "the caller names no revision for the reusable workflow";
  if (patrolRef !== null && patrolRef !== uses)
    return `patrol_ref ${patrolRef} is not the revision of the reusable workflow (${uses})`;
  if (lockRevision !== undefined && lockRevision !== uses)
    return `the caller's revision ${uses} is not the module's lock revision (${lockRevision})`;
  return null;
}

/** The registry with only the base and the module under test pinned; every other pin is preserved. */
export function overlayRegistry(registry: Registry, patrolRef: string, module: string, moduleSha: string): Registry {
  if (!SHA.test(patrolRef)) throw new Error(`invalid patrol ref ${patrolRef}`);
  if (!SHA.test(moduleSha)) throw new Error(`invalid ${module} sha ${moduleSha}`);
  const next = structuredClone(registry);
  next.release ??= {};
  next.release.modules ??= {};
  next.release.modules.patrol = { sha: patrolRef };
  next.release.modules[module] = { sha: moduleSha };
  return next;
}

function run(argv: string[], cwd: string): string {
  const done = Bun.spawnSync(["git", ...argv], { cwd, env: { ...process.env, GIT_TERMINAL_PROMPT: "0" } });
  if (done.exitCode !== 0) throw new Error(`git ${argv.join(" ")}: ${done.stderr.toString()}`);
  return done.stdout.toString().trim();
}

/** A bare repository whose `main` is the checkout's exact HEAD; returns the SHA it carries. */
export function prepareBare(checkout: string, bare: string): string {
  const head = run(["rev-parse", "HEAD"], checkout);
  if (!SHA.test(head)) throw new Error(`invalid checkout head ${head}`);
  run(["init", "--quiet", "--bare", bare], checkout);
  run(["push", "--quiet", bare, "HEAD:refs/heads/main"], checkout);
  const pushed = run(["--git-dir", bare, "rev-parse", "refs/heads/main"], checkout);
  if (pushed !== head) throw new Error(`the remote carries ${pushed}, the checkout is ${head}`);
  return head;
}

function required(env: Record<string, string | undefined>, name: string): string {
  const value = env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
}

if (import.meta.main) {
  const env = process.env;
  const patrolRoot = resolve(required(env, "PATROL_ROOT"));
  const callerRoot = resolve(required(env, "PATROL_CALLER_ROOT"));
  // The caller's two revisions, checked before a bare remote or an install exists: a mismatch is a 422 or an install of
  // a different commit, and neither is what the pull request asked for.
  {
    const workflow = readFileSync(join(callerRoot, ".github/workflows/install-e2e.yml"), "utf8");
    const lock = JSON.parse(readFileSync(join(callerRoot, "patrol.lock.json"), "utf8")) as { revision?: string };
    const problem = callerProblem(workflow, lock.revision);
    if (problem !== null) throw new Error(problem);
  }
  const patrolRef = required(env, "PATROL_PATROL_REF");
  const caseName = required(env, "PATROL_LINUX_CASE");
  const asked = linuxCase(caseName, "");
  const [module, ...rest] = asked.modules;
  if (!module || rest.length > 0) throw new Error(`PATROL_LINUX_CASE must name exactly one module, got '${caseName}'`);
  const moduleSha = required(env, `PATROL_MODULE_SHA_${module.toUpperCase()}`);

  const patrolHead = run(["rev-parse", "HEAD"], patrolRoot);
  if (patrolHead !== patrolRef) throw new Error(`Patrol is at ${patrolHead}, not at ${patrolRef}`);
  const callerHead = run(["rev-parse", "HEAD"], callerRoot);
  if (callerHead !== moduleSha) throw new Error(`${module} is at ${callerHead}, not at ${moduleSha}`);

  const work = mkdtempSync(join(env.RUNNER_TEMP ?? tmpdir(), "patrol-module-caller-"));
  const baseBare = join(work, "patrol.git");
  const moduleBare = join(work, `${module}.git`);
  prepareBare(patrolRoot, baseBare);
  prepareBare(callerRoot, moduleBare);

  const registryPath = join(patrolRoot, "modules.json");
  const registry = JSON.parse(readFileSync(registryPath, "utf8")) as Registry;
  writeFileSync(registryPath, `${JSON.stringify(overlayRegistry(registry, patrolRef, module, moduleSha), null, 2)}\n`);

  const childEnv: Record<string, string> = {
    ...(Object.fromEntries(Object.entries(env).filter(([, value]) => typeof value === "string")) as Record<
      string,
      string
    >),
    PATROL_LINUX_PINNED: "1",
    PATROL_LINUX_CASE: caseName,
    PATROL_LINUX_MODULES: module,
    PATROL_INSTALL_REMOTE_PATROL: baseBare,
    [`PATROL_INSTALL_REMOTE_${module.toUpperCase()}`]: moduleBare,
  };
  delete childEnv.PATROL_INSTALL_HEAD;
  const child = Bun.spawn(["bun", join(patrolRoot, "scripts", "install-e2e", "linux.ts")], {
    cwd: patrolRoot,
    env: childEnv,
    stdout: "inherit",
    stderr: "inherit",
  });
  process.exit(await child.exited);
}
