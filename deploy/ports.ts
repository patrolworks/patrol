/** Validate the configured host ports against the selected module manifests before starting services. */
import type { PatrolConfig } from "../contract/config/config.ts";
import type { ModuleManifest } from "../contract/module/manifest.ts";
import type { PortProbe } from "./postgres.ts";

/** How long an installation waits for a port that something else still holds, and how long a remove waits. */
export const PORT_RELEASE_INSTALL_MS = 10_000;
export const PORT_RELEASE_REMOVE_MS = 30_000;
const PORT_RELEASE_PAUSE_MS = 500;

export type PortWaitOptions = {
  timeoutMs?: number;
  pauseMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** Who holds the port, when the installation's own records can say. */
  describe?: (key: string, value: number) => Promise<string | null>;
};

/**
 * A port that is released asynchronously — a container that is still stopping, a forwarder that has not let go — is not
 * a port somebody else owns. It is waited for, and only a port still held at the end is a failure.
 */
export async function waitForRelease(
  entries: readonly { key: string; value: number }[],
  probe: PortProbe,
  options: PortWaitOptions = {},
): Promise<void> {
  if (entries.length === 0) return;
  const timeoutMs = options.timeoutMs ?? PORT_RELEASE_REMOVE_MS;
  const pauseMs = options.pauseMs ?? PORT_RELEASE_PAUSE_MS;
  const now = options.now ?? (() => Date.now());
  const sleep = options.sleep ?? ((ms: number) => Bun.sleep(ms));
  const started = now();
  let busy: { key: string; value: number }[] = [];
  for (;;) {
    busy = [];
    for (const entry of entries) if (await probe(entry.value)) busy.push(entry);
    if (busy.length === 0) return;
    if (now() - started >= timeoutMs) break;
    await sleep(pauseMs);
  }
  const held: string[] = [];
  for (const entry of busy) {
    const owner = options.describe === undefined ? null : await options.describe(entry.key, entry.value);
    held.push(`${entry.key}: port ${entry.value} is still in use${owner === null ? "" : ` (${owner})`}`);
  }
  throw new Error(`${held.join("; ")} after ${Math.round(timeoutMs / 1000)}s`);
}

export async function validatePorts(
  config: PatrolConfig,
  manifests: readonly ModuleManifest[],
  probe: PortProbe,
  owns: (key: string, port: number) => Promise<boolean> = async () => false,
  release: PortWaitOptions = {},
): Promise<Record<string, number>> {
  if (config.namespace === undefined && config.module_ports === undefined) return {};
  const byId = new Map(manifests.map((manifest) => [manifest.id, manifest]));
  for (const id of Object.keys(config.module_ports ?? {}))
    if (!byId.has(id)) throw new Error(`module_ports.${id}: module is not selected or installed`);
  const defaults = new Set([5432, 55432, 3210]);
  for (const manifest of manifests) {
    defaults.add(manifest.listen.port);
    for (const offer of manifest.offers ?? [])
      for (const endpoint of Object.values(offer.urls)) if (endpoint.port !== undefined) defaults.add(endpoint.port);
  }
  const ports: { key: string; value: number }[] = [
    { key: "postgres.port", value: config.postgres.port },
    ...(config.postgres.test_port === undefined
      ? []
      : [{ key: "postgres.test_port", value: config.postgres.test_port }]),
    { key: "shell.port", value: config.shell.port },
  ];
  for (const manifest of manifests) {
    const mapping = config.module_ports?.[manifest.id];
    if (!mapping && config.namespace !== undefined) throw new Error(`module_ports.${manifest.id}.listen is required`);
    ports.push({ key: `module_ports.${manifest.id}.listen`, value: mapping?.listen ?? manifest.listen.port });
    const endpoints = new Map<string, number | undefined>();
    for (const offer of manifest.offers ?? [])
      for (const [name, endpoint] of Object.entries(offer.urls)) {
        if (endpoints.has(name)) throw new Error(`module_ports.${manifest.id}.endpoints.${name}: ambiguous endpoint`);
        endpoints.set(name, endpoint.port);
      }
    for (const name of Object.keys(mapping?.endpoints ?? {}))
      if (!endpoints.has(name))
        throw new Error(`module_ports.${manifest.id}.endpoints.${name}: endpoint is not offered`);
    for (const [name, original] of endpoints) {
      const configured = mapping?.endpoints[name];
      if (original !== undefined && configured === undefined && config.namespace !== undefined)
        throw new Error(`module_ports.${manifest.id}.endpoints.${name} is required`);
      const value = configured ?? original;
      if (value !== undefined) ports.push({ key: `module_ports.${manifest.id}.endpoints.${name}`, value });
    }
  }
  const used = new Map<number, string>();
  for (const { key, value } of ports) {
    if (config.namespace !== undefined && defaults.has(value))
      throw new Error(`${key}: port ${value} is reserved for a default installation`);
    const previous = used.get(value);
    if (previous) throw new Error(`${key}: port ${value} is also used by ${previous}`);
    used.set(value, key);
    if (await probe(value)) {
      if (await owns(key, value)) continue;
      // The port may be a container that is still stopping after a remove: it is waited for, with the install's budget.
      await waitForRelease([{ key, value }], probe, {
        ...release,
        timeoutMs: release.timeoutMs ?? PORT_RELEASE_INSTALL_MS,
      });
    }
  }
  return Object.fromEntries(ports.map(({ key, value }) => [key, value]));
}

export type PortRecord = { version: 1; namespace: string; values: Record<string, number> };

/** A busy port belongs to this installation only when both the record and live owner agree. */
export async function portOwnership(
  record: PortRecord | undefined,
  namespace: string,
  key: string,
  value: number,
  alive: () => Promise<boolean>,
): Promise<boolean> {
  return record?.version === 1 && record.namespace === namespace && record.values[key] === value && (await alive());
}

/** Additive environment for a module; the configure JSON remains unchanged. */
export function modulePortEnv(config: PatrolConfig, id: string): Record<string, string> {
  const mapping = config.module_ports?.[id];
  return {
    ...(config.namespace ? { PATROL_NAMESPACE: config.namespace } : {}),
    ...(mapping ? { PATROL_LISTEN_PORT: String(mapping.listen) } : {}),
    ...Object.fromEntries(
      Object.entries(mapping?.endpoints ?? {}).map(([name, value]) => [
        `PATROL_ENDPOINT_${name.toUpperCase().replaceAll("-", "_")}`,
        String(value),
      ]),
    ),
  };
}

/** Explicit values only, before reading releases or contacting a runtime. */
export function configuredPorts(config: PatrolConfig): Record<string, number> {
  const result: Record<string, number> = { "postgres.port": config.postgres.port, "shell.port": config.shell.port };
  if (config.postgres.test_port !== undefined) result["postgres.test_port"] = config.postgres.test_port;
  for (const [id, mapping] of Object.entries(config.module_ports ?? {})) {
    result[`module_ports.${id}.listen`] = mapping.listen;
    for (const [name, value] of Object.entries(mapping.endpoints))
      result[`module_ports.${id}.endpoints.${name}`] = value;
  }
  return result;
}

/** Never claim to change a live installation's binding without a controlled migration. */
export function assertUnchangedPorts(
  record: PortRecord,
  namespace: string,
  requested: Record<string, number>,
  requireAll = true,
): void {
  if (record.version !== 1 || record.namespace !== namespace)
    throw new Error("installed namespace does not match this configuration; use a separate installation home");
  for (const [key, old] of Object.entries(record.values)) {
    const value = requested[key];
    if (value === undefined && !requireAll) continue;
    if (value === undefined)
      throw new Error(
        `${key}: registered ${old}, but no port was requested; restore the registered port or remove and install the namespace again`,
      );
    if (value !== old)
      throw new Error(
        `${key}: registered ${old}, requested ${value}; remove and install the namespace again, or restore the registered port`,
      );
  }
}
