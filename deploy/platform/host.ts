/** The service manager of this machine: the port wired to real files and to the executor of the install. */
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { installationNames } from "../../contract/runtime/index.ts";
import { parseConfig, readNamespace } from "../config.ts";
import type { Layout } from "../layout.ts";
import type { MachineDeps } from "../machine.ts";
import { hostForeground } from "./foreground.ts";
import { managerFor, type ServiceManager, type Unit } from "./manager.ts";

export function serviceManager(deps: MachineDeps): ServiceManager {
  if (process.env.PATROL_SERVICE_MANAGER === "foreground") {
    const config = parseConfig(readFileSync(deps.layout.config, "utf8"), deps.layout.home);
    const manager = hostForeground(config.stateDir);
    return {
      ...manager,
      install: (unit) => manager.install({ ...unit, env: { ...unit.env, PATROL_SERVICE_MANAGER: "foreground" } }),
    };
  }
  return managerFor(deps.platform ?? "auto", {
    home: deps.layout.home,
    uid: deps.uid,
    exec: (args) => deps.exec(args),
    exists: existsSync,
    write: async (path, contents) => {
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      writeFileSync(path, contents, { mode: 0o600 });
    },
    remove: async (path) => {
      rmSync(path, { force: true });
    },
  });
}

/** What to do with a service that is already there needs its identity only. */
export function serviceRef(name: string): Unit {
  return { name, command: "", args: [], env: {}, workdir: "", keepAlive: false, runAtLoad: false, logs: "" };
}

/** The installation's service identity, shared by creation and every later lookup. */
export function serviceName(at: Layout, name: string): string {
  return `${installationNames(readNamespace(at.config, at.home)).servicePrefix}${name}`;
}
