/** Connect consumers to installed providers without exposing credential values to the command line or log. */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { ModuleManifest } from "../contract/module/manifest.ts";
import { readManifest } from "../contract/module/manifest.ts";
import { parseConfig } from "./config.ts";
import { buildConfigureInput, configureModule, resolveIntegrations } from "./configure.ts";
import { moduleSecretKey, moduleSecretsPath, pairCredentials, writePrivateAtomic } from "./credentials.ts";
import { installedIds } from "./installed.ts";
import { moduleEnv, unitsFor } from "./lifecycle.ts";
import { type MachineDeps, readInstalled } from "./machine.ts";
import { serviceManager } from "./platform/host.ts";
import { modulePortEnv } from "./ports.ts";
import { readEnvFile } from "./postgres.ts";

export type PairModule = { manifest: ModuleManifest; tree: string; url: string };

/** Read the installed graph; an optional release overrides the currently installed version. */
export function installedPairModules(deps: MachineDeps, extra?: PairModule, exclude?: string): PairModule[] {
  const at = deps.layout;
  const items: PairModule[] = [];
  for (const id of installedIds(at)) {
    if (id === "patrol" || id === exclude || id === extra?.manifest.id) continue;
    const url = readInstalled(at.installed(id))?.url;
    if (!url) throw new Error(`Missing address for ${id}`);
    const tree = at.current(id);
    items.push({ tree, url, manifest: readManifest(tree) });
  }
  if (extra && extra.manifest.id !== exclude) items.push(extra);
  return items;
}

/** Synchronize secrets, configure consumers, and restart their running units if their configuration changed. */
export async function pairModules(
  deps: MachineDeps,
  items: PairModule[],
  options: {
    only?: string;
    exclude?: string;
    affected?: readonly string[];
    skipRestart?: string;
    forceProvider?: string;
    forceConsumer?: string;
  } = {},
): Promise<void> {
  const at = deps.layout;
  const config = parseConfig(readFileSync(at.config, "utf8"), at.home).patrol;
  const installed = Object.fromEntries(items.map(({ manifest, url }) => [manifest.id, { url }]));
  const manager = serviceManager(deps);
  if (items[0]) resolveIntegrations(items[0].manifest, items, config);
  if (options.only) {
    const selected = items.find((item) => item.manifest.id === options.only);
    if (selected) pairCredentials(at, selected.manifest);
  }
  for (const consumer of items) {
    const { manifest } = consumer;
    if (
      !manifest.uses?.length ||
      (options.only && options.only !== manifest.id) ||
      options.exclude === manifest.id ||
      (options.affected && !manifest.uses.some((use) => options.affected?.includes(use.name)))
    )
      continue;
    const integrations = resolveIntegrations(manifest, items, config);
    const envPath = moduleSecretsPath(at, manifest.id);
    const env = readEnvFile(envPath);
    const beforeEnv = JSON.stringify([...env]);
    const metaPath = join(at.root, "pairing", `${manifest.id}.json`);
    const meta: Record<string, string> = existsSync(metaPath) ? JSON.parse(readFileSync(metaPath, "utf8")) : {};
    const beforeMeta = JSON.stringify(meta);
    for (const use of manifest.uses) {
      const key = moduleSecretKey(manifest.id, use.secret);
      const integration = integrations[use.name];
      if (!integration) {
        env.delete(key);
        delete meta[use.name];
        continue;
      }
      const provider = items.find((item) => item.manifest.id === integration.provider);
      const offer = provider?.manifest.offers?.find((item) => item.name === use.name);
      if (!provider || !offer) throw new Error(`Missing provider for ${use.name}`);
      let token: string;
      if (offer.grant === "static") {
        token =
          readEnvFile(moduleSecretsPath(at, provider.manifest.id)).get(
            moduleSecretKey(provider.manifest.id, offer.credential),
          ) ?? "";
        if (!token) throw new Error(`Missing credential for ${use.name}`);
        delete meta[use.name];
      } else {
        const fingerprint = JSON.stringify({
          provider: provider.manifest.id,
          url: provider.url,
          instance: config.instance,
          repositories: Object.keys(config.repositories).sort(),
        });
        const existing = env.get(key);
        if (
          existing &&
          meta[use.name] === fingerprint &&
          options.forceProvider !== provider.manifest.id &&
          options.forceConsumer !== manifest.id
        )
          token = existing;
        else {
          const command = provider.manifest.lifecycle.grant;
          if (!command) throw new Error(`Missing grant for ${use.name}`);
          const input = {
            version: 1,
            consumer: manifest.id,
            instance: config.instance,
            repositories: Object.keys(config.repositories).sort(),
            role: "read,write",
          };
          const result = await deps.exec(["sh", "-c", command], {
            cwd: provider.tree,
            stdin: JSON.stringify(input),
            env: moduleEnv(at, provider.manifest, Number(new URL(provider.url).port)),
          });
          if (result.code !== 0) {
            // The grant prints its token on stdout only, so its stderr is safe to show and says why it refused.
            const why = result.err.trim().split("\n").slice(-3).join(" | ").slice(0, 400) || `exit ${result.code}`;
            throw new Error(`Grant ${provider.manifest.id} for ${manifest.id} (${use.name}) failed: ${why}`);
          }
          token = result.out.trim();
          if (!token || /\s/.test(token)) throw new Error(`Invalid grant for ${use.name}`);
          meta[use.name] = fingerprint;
        }
      }
      env.set(key, token);
    }
    const changed = JSON.stringify([...env]) !== beforeEnv;
    if (changed) writePrivateAtomic(envPath, [...env].map(([key, value]) => `${key}=${value}\n`).join(""));
    if (JSON.stringify(meta) !== beforeMeta) writePrivateAtomic(metaPath, `${JSON.stringify(meta)}\n`);
    const target = join(at.configDir, manifest.config);
    const previous = existsSync(target) ? readFileSync(target, "utf8") : null;
    await configureModule(
      deps.exec,
      consumer.tree,
      target,
      buildConfigureInput(manifest.id, config, installed, integrations),
      modulePortEnv(config, manifest.id),
    );
    const configChanged = previous !== readFileSync(target, "utf8");
    const forced = Boolean(
      options.forceProvider && Object.values(integrations).some((item) => item.provider === options.forceProvider),
    );
    if ((changed || configChanged || forced) && options.skipRestart !== manifest.id) {
      for (const unit of unitsFor(at, consumer.tree, manifest, Number(new URL(consumer.url).port)))
        if (manager.installed(unit)) await manager.restart(unit);
    }
  }
}
