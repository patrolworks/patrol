/** The release matrix: which version of each shared contract the release carries, and whether a checkout has it. */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

export type ModuleEntry = {
  correlation?: string;
  contract?: { version: string };
  contextContract?: string;
};

export type Release = {
  name: string;
  contracts: { trace: string; context: string; correlation: string } & Record<string, string>;
  /** The commit of each repository this release installs; filled by `deploy.sh release-lock`. */
  modules: Record<string, { sha: string }>;
};

/** `release` is the matrix; every other key is a module. */
export type ModulesJson = { release: Release } & { [module: string]: ModuleEntry | Release };

const read = (path: string): string | null => (existsSync(path) ? readFileSync(path, "utf8").trim() : null);

/** `**Version:** 1` in the correlation copy. */
function correlationVersion(path: string): string | null {
  const text = read(path);
  return text?.match(/^\*\*Version:\*\*\s*(\S+)/m)?.[1] ?? null;
}

/**
 * Why `module`'s checkout may not be installed in this release, or null. A contract the module does not carry (no
 * entry in `modules.json`) is not required, and a module that is not in the matrix is not checked.
 */
export function matrixProblem(module: string, checkout: string, modules: ModulesJson): string | null {
  const entry = modules[module] as ModuleEntry | undefined;
  if (!entry || module === "release") return null;
  const { name, contracts } = modules.release;
  const wanted: [string, string | null, string][] = [];
  if (entry.contract) wanted.push(["trace", read(join(checkout, entry.contract.version)), contracts.trace]);
  if (entry.contextContract)
    wanted.push(["context", read(join(checkout, entry.contextContract, "version")), contracts.context]);
  if (entry.correlation)
    wanted.push(["correlation", correlationVersion(join(checkout, entry.correlation)), contracts.correlation]);
  for (const [contract, found, needed] of wanted)
    if (found !== needed)
      return `${module} carries ${contract} contract ${found ?? "none"}, release ${name} needs ${needed}`;
  return null;
}

export function loadModules(path: string): ModulesJson {
  return JSON.parse(readFileSync(path, "utf8")) as ModulesJson;
}
