import { readManifest } from "../contract/module/manifest.ts";
import { readNamespace } from "./config.ts";
import { moduleEnv, runDrain } from "./lifecycle.ts";
import { type MachineDeps, readInstalled, writeInstalled } from "./machine.ts";

/** An interrupted update can leave its module draining. Resume it using its own manifest. */
export async function resumeAfterInterruption(deps: MachineDeps, id: string): Promise<void> {
  if (id === "patrol") return;
  const state = readInstalled(deps.layout.installed(id));
  if (!state) return;
  const tree = deps.layout.current(id);
  const manifest = readManifest(tree);
  if (manifest.id !== id) throw new Error(`Manifest id does not match ${id}`);
  try {
    await runDrain(
      deps.exec,
      tree,
      manifest,
      "off",
      deps.log,
      undefined,
      readNamespace(deps.layout.config, deps.layout.home),
      moduleEnv(deps.layout, manifest),
    );
    if (state.attention) {
      const { attention: _attention, ...cleared } = state;
      writeInstalled(deps.layout.installed(id), cleared);
    }
  } catch (error) {
    writeInstalled(deps.layout.installed(id), { ...state, attention: "drained" });
    throw new Error(`attention: drained (${error instanceof Error ? error.message : String(error)})`);
  }
}
