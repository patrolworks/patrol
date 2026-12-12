/**
 * Pairs credentials declared in `patrol.module.json` between a module's private env file and `shell-secrets.env`.
 * Values are generated from `crypto.randomBytes(32)` and never logged or passed via command arguments.
 */
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { ModuleCredential, ModuleManifest } from "../contract/module/manifest.ts";
import type { Layout } from "./layout.ts";
import { readEnvFile } from "./postgres.ts";

export const envId = (id: string): string => id.toUpperCase().replaceAll("-", "_");
export const moduleSecretKey = (id: string, secret: string): string => `PATROL_${envId(id)}_${secret}`;
export const shellTokenKey = (id: string, role: ModuleCredential["role"]): string =>
  `PATROL_SHELL_${envId(id)}_${role.toUpperCase()}_TOKEN`;
export const moduleSecretsPath = (at: Layout, id: string): string => join(at.configDir, `${id}-secrets.env`);
export const shellSecretsPath = (at: Layout): string => join(at.configDir, "shell-secrets.env");
export const generateToken = (): string => randomBytes(32).toString("hex");

export function writePrivateAtomic(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const temp = `${path}.${process.pid}.${crypto.randomUUID()}.tmp`;
  writeFileSync(temp, content, { mode: 0o600 });
  chmodSync(temp, 0o600);
  renameSync(temp, path);
}

function serializeEnv(entries: Map<string, string>): string {
  return [...entries.entries()].map(([key, value]) => `${key}=${value}\n`).join("");
}

/** Generate missing (or all, on `rotate`) module credentials and sync them into `shell-secrets.env` atomically. */
export function pairCredentials(
  at: Layout,
  manifest: Pick<ModuleManifest, "id" | "credentials"> & Partial<Pick<ModuleManifest, "offers">>,
  options: { rotate?: boolean; generate?: () => string } = {},
): { paired: number } {
  const declarations = manifest.credentials ?? [];
  const offered = [
    ...new Set((manifest.offers ?? []).filter((offer) => offer.grant === "static").map((offer) => offer.credential)),
  ];
  if (!declarations.length && !offered.length) return { paired: 0 };

  const nextToken = options.generate ?? generateToken;
  const modPath = moduleSecretsPath(at, manifest.id);
  const shellPath = shellSecretsPath(at);
  const modEnv = readEnvFile(modPath);
  const shellEnv = readEnvFile(shellPath);
  let modChanged = false;
  let shellChanged = false;

  for (const { secret, role } of declarations) {
    const modKey = moduleSecretKey(manifest.id, secret);
    let value = modEnv.get(modKey);
    if (options.rotate || !value) {
      value = nextToken();
      modEnv.set(modKey, value);
      modChanged = true;
    }
    const shellKey = shellTokenKey(manifest.id, role);
    if (shellEnv.get(shellKey) !== value) {
      shellEnv.set(shellKey, value);
      shellChanged = true;
    }
  }

  for (const secret of offered) {
    if (declarations.some((entry) => entry.secret === secret)) continue;
    const key = moduleSecretKey(manifest.id, secret);
    if (options.rotate || !modEnv.get(key)) {
      modEnv.set(key, nextToken());
      modChanged = true;
    }
  }

  if (modChanged) writePrivateAtomic(modPath, serializeEnv(modEnv));
  if (shellChanged) writePrivateAtomic(shellPath, serializeEnv(shellEnv));
  return {
    paired:
      declarations.length + offered.filter((secret) => !declarations.some((entry) => entry.secret === secret)).length,
  };
}

/** Remove only `PATROL_SHELL_<ID>_*_TOKEN` entries for `id`, preserving `PATROL_SHELL_DATABASE_URL` and other modules. */
export function unpairCredentials(at: Layout, id: string): void {
  const shellPath = shellSecretsPath(at);
  if (!existsSync(shellPath)) return;
  const shellEnv = readEnvFile(shellPath);
  const prefix = `PATROL_SHELL_${envId(id)}_`;
  let removed = false;
  for (const key of [...shellEnv.keys()]) {
    if (key.startsWith(prefix) && key.endsWith("_TOKEN")) {
      shellEnv.delete(key);
      removed = true;
    }
  }
  if (removed) writePrivateAtomic(shellPath, serializeEnv(shellEnv));
}
