/** Read and update release pins without modifying unrelated registry metadata. */
import { readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";

const SHA = /^[0-9a-f]{40}$/;
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid release registry");
  return value as Record<string, unknown>;
}
export function lockedSha(registry: unknown, module: string, head: boolean): string | null {
  if (head) return null;
  const root = object(registry);
  const release = object(root.release);
  const modules = object(release.modules);
  const entry = modules[module];
  const sha = entry && typeof entry === "object" && "sha" in entry ? entry.sha : undefined;
  if (typeof sha !== "string" || !SHA.test(sha)) throw new Error(`Missing or invalid release.modules.${module}.sha`);
  return sha;
}
export function releaseLock(path: string, installed: Record<string, string>): void {
  for (const [id, sha] of Object.entries(installed))
    if (!SHA.test(sha)) throw new Error(`Invalid installed sha for ${id}`);
  const registry = object(JSON.parse(readFileSync(path, "utf8")));
  const modules = object(object(registry.release).modules);
  for (const [id, sha] of Object.entries(installed)) modules[id] = { sha };
  const temporary = `${path}.${crypto.randomUUID()}.tmp`;
  try {
    writeFileSync(temporary, `${JSON.stringify(registry, null, 2)}\n`, { flag: "wx" });
    renameSync(temporary, path);
  } finally {
    rmSync(temporary, { force: true });
  }
}
