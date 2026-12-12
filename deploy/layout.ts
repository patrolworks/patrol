/** Where an installation of the Patrol keeps its things. Configuration and secrets stay outside the versions. */
import { join } from "node:path";
import type { Module } from "./plan.ts";

export function layout(home: string) {
  const root = join(home, ".patrol");
  const configDir = join(home, ".config/patrol");
  return {
    home,
    root,
    configDir,
    config: join(configDir, "patrol.yaml"),
    secrets: join(configDir, "secrets.env"),
    releases: join(root, "releases"),
    backups: join(root, "backups"),
    logs: join(root, "logs"),
    mirror: (module: Module) => join(root, "git", `${module}.git`),
    /** The version of a module that runs. */
    current: (module: Module) => join(root, "current", module),
    installed: (module: Module) => join(root, "installed", `${module}.json`),
  };
}

export type Layout = ReturnType<typeof layout>;
