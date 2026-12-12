import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { stringify } from "yaml";
import { parseConfig } from "./config.ts";
import { installedIds } from "./installed.ts";
import { installedPort } from "./lifecycle.ts";
import type { MachineDeps } from "./machine.ts";
import { readInstalled } from "./machine.ts";
import { serviceManager, serviceName, serviceRef } from "./platform/host.ts";

/** Write only non-secret shell configuration derived from installed records. */
export async function refreshShell(deps: MachineDeps, restart: boolean): Promise<void> {
  const at = deps.layout;
  const path = join(at.configDir, "shell.yaml");
  const config = parseConfig(readFileSync(at.config, "utf8"), at.home).patrol;
  const shell = {
    host: "127.0.0.1",
    port: config.shell.port,
    trusted_hosts: [...new Set(["127.0.0.1", ...config.shell.trusted_hosts])],
  };
  const modules: Record<string, { url: string }> = {};
  for (const id of installedIds(at)) {
    if (id === "patrol") continue;
    const installed = readInstalled(at.installed(id));
    const port = installedPort(installed?.url);
    modules[id] = { url: `http://127.0.0.1:${port}` };
  }
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(`${path}.tmp`, stringify({ shell, modules }), { mode: 0o600 });
  renameSync(`${path}.tmp`, path);
  const manager = serviceManager(deps);
  const shellUnit = serviceRef(serviceName(deps.layout, "shell"));
  if (restart && manager.installed(shellUnit)) await manager.restart(shellUnit);
}
