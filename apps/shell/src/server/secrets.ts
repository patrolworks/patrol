import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import type { ModuleBackend } from "./registry.ts";

export type ShellSecrets = Record<string, string | undefined>;

const modulesJson = resolve(import.meta.dir, "../../../../modules.json");

function optionalModulesFromRegistry(): string[] {
  const registry = JSON.parse(readFileSync(modulesJson, "utf8")) as Record<
    string,
    { packageName?: unknown; install?: unknown }
  >;
  return Object.entries(registry)
    .filter(([, entry]) => typeof entry.packageName === "string" && entry.install === "optional")
    .map(([id]) => id);
}

const envId = (id: string): string => id.toUpperCase().replaceAll("-", "_");

function allowedKeys(modules: readonly string[]): Set<string> {
  const keys = new Set<string>(["PATROL_SHELL_DATABASE_URL"]);
  for (const id of modules) {
    const upper = envId(id);
    keys.add(`PATROL_SHELL_${upper}_READ_TOKEN`);
    keys.add(`PATROL_SHELL_${upper}_OPERATOR_TOKEN`);
  }
  return keys;
}

export function loadShellSecrets(path: string, options: { modules?: readonly string[] } = {}): ShellSecrets {
  const stat = statSync(path);
  if (
    !stat.isFile() ||
    (stat.mode & 0o777) !== 0o600 ||
    (typeof process.getuid === "function" && stat.uid !== process.getuid())
  )
    throw new Error("secret file must be owned by the current user and have mode 0600");
  const allowed = allowedKeys(options.modules ?? optionalModulesFromRegistry());
  const result: ShellSecrets = {};
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    if (!line || line.startsWith("#")) continue;
    const match = /^(PATROL_SHELL_[A-Z0-9_]+)=([^\s]+)$/.exec(line);
    const key = match?.[1];
    if (!key || !allowed.has(key) || Object.hasOwn(result, key) || !match?.[2]) throw new Error("invalid secret file");
    result[key] = match[2];
  }
  return result;
}

export function credentialsOf(
  secrets: ShellSecrets,
  backends: readonly Pick<ModuleBackend, "backend" | "routes">[] = [],
): (backend: ModuleBackend["backend"], kind: "read" | "operator") => string | null {
  return (backend, kind) => {
    const prefix = `PATROL_SHELL_${envId(backend)}`;
    if (kind === "read") return secrets[`${prefix}_READ_TOKEN`] ?? null;
    const operatorToken = secrets[`${prefix}_OPERATOR_TOKEN`];
    if (operatorToken) return operatorToken;
    const descriptor = backends.find((entry) => entry.backend === backend);
    const readOnlyModule = descriptor?.routes.every((route) => route.credential === "read");
    return readOnlyModule ? (secrets[`${prefix}_READ_TOKEN`] ?? null) : null;
  };
}
