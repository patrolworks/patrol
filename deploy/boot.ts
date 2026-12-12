import { readManifest } from "../contract/module/manifest.ts";
import { runtimeOf } from "../contract/runtime/index.ts";
import { installedIds } from "./installed.ts";
import { installedPort, unitsFor } from "./lifecycle.ts";
import { type MachineDeps, readInstalled } from "./machine.ts";
import { serviceManager } from "./platform/host.ts";
import { postgres } from "./postgres.ts";

/** Start each installed module independently; one failure does not block the others. */
export async function boot(deps: MachineDeps, log: Pick<Console, "log" | "error">): Promise<void> {
  const runtime = runtimeOf("auto", (argv) => deps.exec([...argv]), process.env, deps.platform);
  await postgres({
    runtime,
    layout: deps.layout,
    ...(deps.portInUse ? { portInUse: deps.portInUse } : {}),
  }).install();
  const manager = serviceManager(deps);
  for (const id of installedIds(deps.layout)) {
    if (id === "patrol") continue;
    try {
      const tree = deps.layout.current(id);
      const manifest = readManifest(tree);
      if (manifest.id !== id) throw new Error("Manifest id does not match installation");
      const port = installedPort(readInstalled(deps.layout.installed(id))?.url);
      for (const unit of unitsFor(deps.layout, tree, manifest, port)) await manager.start(unit);
      log.log(`${id} started`);
    } catch (error) {
      log.error(`${id} startup failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
}
