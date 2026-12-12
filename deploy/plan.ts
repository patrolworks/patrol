/** The modules a deploy installs, where the registry lists them, and what a module's manifest promises. */
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** The ids a deploy knows. They come from `modules.json`; this is the type the rest of the deploy is written against. */
export type Module = string;

type Installation = "base" | "optional";
type RegistryEntry = { packageName?: unknown; install?: unknown };
type Registry = Record<string, unknown>;

/**
 * The registry lists the modules of the family: every entry that names a package is one, and `install` says whether a
 * first install brings it (`base`, in registry order) or a deploy asks for it (`optional`).
 */
export function modulesOf(registry: Registry): { base: string[]; all: string[] } {
  const modules = Object.entries(registry).filter(([, entry]) => namesPackage(entry));
  const of = (installation: Installation): string[] =>
    modules
      .filter(([id, entry]) => {
        const { install } = entry as RegistryEntry;
        if (install !== "base" && install !== "optional") {
          throw new Error(`${id} has no install in modules.json`);
        }
        return install === installation;
      })
      .map(([id]) => id);
  const base = of("base");
  return { base, all: [...base, ...of("optional")] };
}

function namesPackage(entry: unknown): boolean {
  return entry !== null && typeof entry === "object" && typeof (entry as RegistryEntry).packageName === "string";
}

const REGISTRY = JSON.parse(readFileSync(join(import.meta.dir, "..", "modules.json"), "utf8")) as Registry;
const { base: BASE, all: ALL } = modulesOf(REGISTRY);

/** The order of a first install: the stack, the bridge that counts on it, and what deploys them. */
export const BASE_MODULES = BASE as readonly Module[];
export const MODULES = ALL as readonly Module[];

/** `changed` is relative to the module's repository; `busy` is a card in progress. Empty when nobody has to confirm. */
export function risks(module: Module, changed: readonly string[], busy: boolean): string[] {
  const touches = (pattern: RegExp) => changed.some((path) => pattern.test(path));
  const found: string[] = [];
  if (module === "patrol") return touches(/^deploy\//) ? ["the deploy service changed"] : [];
  if (touches(/^packages\/[^/]+(\/src\/store)?\/migrations\//))
    found.push("database migrations changed: going back does not undo them");
  if (touches(/^deployment\/(host-image|openshell)\//))
    found.push("the sandbox image or policy changed: the image is not rebuilt by a deploy");
  if (busy && touches(/^(agents|rubrics)\//))
    found.push("profiles or rubrics changed with a card in progress: it will block and ask for /retry");
  return found;
}
