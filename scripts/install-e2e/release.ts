/** Resolve the release only in the disposable CI checkout, with the PR revision overriding its module. */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { MODULES } from "../../deploy/plan.ts";
import type { Exec } from "./exec.ts";
import { gitAuthEnv, repositoryOf, resolveRevision } from "./images.ts";

type Registry = { release: { modules: Record<string, { sha: string }> }; [name: string]: unknown };
export async function resolveRelease(options: {
  root: string;
  exec: Exec;
  patrol: string;
  overrides: Record<string, string>;
  token: string;
  log(line: string): void;
}): Promise<Record<string, string>> {
  const path = join(options.root, "modules.json");
  const registry = JSON.parse(readFileSync(path, "utf8")) as Registry;
  const resolved: Record<string, string> = {};
  for (const id of MODULES) {
    const repository = repositoryOf(options.root, id);
    const ref = id === "patrol" ? options.patrol : options.overrides[id] || registry.release.modules[id]?.sha || "main";
    const sha = await resolveRevision(options.exec, repository, ref, gitAuthEnv(options.token, repository));
    if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error(`Invalid release SHA for ${id}`);
    resolved[id] = sha;
  }
  registry.release.modules = Object.fromEntries(Object.entries(resolved).map(([id, sha]) => [id, { sha }]));
  writeFileSync(path, `${JSON.stringify(registry, null, 2)}\n`);
  options.log(`resolved release ${JSON.stringify(resolved)}`);
  return resolved;
}
