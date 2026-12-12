import { readManifest } from "../contract/module/manifest.ts";
import { readNamespace } from "./config.ts";
import type { Layout } from "./layout.ts";
import { lifecycle, moduleEnv, runDrain, unitsFor } from "./lifecycle.ts";
import type { Exec } from "./machine.ts";
import type { ServiceManager } from "./platform/manager.ts";

/** Execute only the selected module's manifest and manage its declared services. */
export function moduleRuntime(
  at: Layout,
  exec: Exec,
  manager: ServiceManager,
  id: string,
  log: (line: string) => void = () => {},
  port?: number,
) {
  const manifestAt = (tree: string) => {
    const manifest = readManifest(tree);
    if (manifest.id !== id) throw new Error(`Manifest id does not match ${id}`);
    return manifest;
  };
  const action = async (tree: string, name: "install" | "upgrade" | "rollback" | "verify" | "backup" | "purge") => {
    const manifest = manifestAt(tree);
    const units = unitsFor(at, tree, manifest, port);
    // A supervisor that keeps running recreates what an upgrade or rollback replaces, and the two fight over it: the
    // units stop first and start again with the new release, even when the command fails.
    const replacing = name === "upgrade" || name === "rollback";
    if (replacing) for (const unit of units) if (manager.installed(unit)) await manager.remove(unit);
    try {
      await lifecycle(
        exec,
        tree,
        manifest,
        name,
        port,
        readNamespace(at.config, at.home),
        moduleEnv(at, manifest, port),
      );
    } catch (error) {
      if (replacing) for (const unit of units) await manager.install(unit).catch(() => {});
      throw error;
    }
    if (name === "install" || replacing) for (const unit of units) await manager.install(unit);
  };
  return {
    async drain(tree: string, on: boolean) {
      await runDrain(
        exec,
        tree,
        manifestAt(tree),
        on ? "on" : "off",
        log,
        port,
        readNamespace(at.config, at.home),
        moduleEnv(at, manifestAt(tree), port),
      );
    },
    install: (tree: string) => action(tree, "install"),
    upgrade: (tree: string) => action(tree, "upgrade"),
    rollback: (tree: string) => action(tree, "rollback"),
    verify: (tree: string) => action(tree, "verify"),
    backup: (tree: string) => action(tree, "backup"),
    purge: (tree: string) => action(tree, "purge"),
    async remove(tree: string) {
      for (const unit of unitsFor(at, tree, manifestAt(tree))) if (manager.installed(unit)) await manager.remove(unit);
    },
  };
}
