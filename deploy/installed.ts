import { existsSync, readdirSync } from "node:fs";
import { dirname } from "node:path";
import type { Layout } from "./layout.ts";

/** A marker names an installed component; reject names that are not valid module ids. */
export function installedIds(at: Layout): string[] {
  const directory = dirname(at.installed("example"));
  if (!existsSync(directory)) return [];
  return readdirSync(directory)
    .filter((name) => /^[a-z][a-z0-9-]*\.json$/.test(name))
    .map((name) => name.slice(0, -5))
    .sort();
}
