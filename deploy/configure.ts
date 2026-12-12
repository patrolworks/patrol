/** Configure modules from the shared operator configuration. */
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  type ConfiguredIntegration,
  type ConfigureInput,
  GENERATED_HEADER,
  type PatrolConfig,
} from "../contract/config/config.ts";
import { readManifest } from "../contract/module/manifest.ts";
import type { Exec } from "./machine.ts";
import { modulePortEnv } from "./ports.ts";

export function buildConfigureInput(
  module: string,
  config: PatrolConfig,
  installed: ConfigureInput["installed"],
  integrations: Record<string, ConfiguredIntegration>,
): ConfigureInput {
  return {
    version: 1,
    module,
    instance: config.instance,
    state_dir: config.state_dir,
    mirrors: join(config.state_dir, "mirrors"),
    github: config.github,
    repositories: config.repositories,
    settings: config.modules[module] ?? {},
    installed,
    integrations,
  };
}

export async function configureModule(
  exec: Exec,
  tree: string,
  target: string,
  input: ConfigureInput,
  env: Record<string, string> = {},
): Promise<void> {
  const manifest = readManifest(tree);
  const command = manifest.lifecycle.configure;
  if (!command) throw new Error(`Module ${manifest.id} has no configure command`);
  const result = await exec(["sh", "-c", command], {
    cwd: tree,
    stdin: JSON.stringify(input),
    ...(Object.keys(env).length ? { env } : {}),
  });
  if (result.code !== 0) throw new Error(`configure ${manifest.id} failed: ${result.err.trim()}`);
  const output = `${GENERATED_HEADER}\n${result.out}`;
  if (existsSync(target) && readFileSync(target, "utf8") === output) {
    if ((statSync(target).mode & 0o777) !== 0o600) chmodSync(target, 0o600);
    return;
  }
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
  const temporary = `${target}.${crypto.randomUUID()}.tmp`;
  try {
    writeFileSync(temporary, output, { mode: 0o600, flag: "wx" });
    renameSync(temporary, target);
  } finally {
    rmSync(temporary, { force: true });
  }
}

/** Resolve only integrations declared by the consumer and offered by installed modules. */
export function resolveIntegrations(
  consumer: import("../contract/module/manifest.ts").ModuleManifest,
  providers: { manifest: import("../contract/module/manifest.ts").ModuleManifest; url: string }[],
  config?: PatrolConfig,
): Record<string, ConfiguredIntegration> {
  const offers = new Map<string, { provider: string; urls: Record<string, string> }>();
  for (const { manifest, url } of providers) {
    for (const offer of manifest.offers ?? []) {
      if (offers.has(offer.name)) throw new Error(`Multiple providers offer ${offer.name}`);
      const base = new URL(url);
      const urls: Record<string, string> = {};
      for (const [name, endpoint] of Object.entries(offer.urls)) {
        const resolved = new URL(base);
        const endpointPort = config?.module_ports?.[manifest.id]?.endpoints[name] ?? endpoint.port;
        if (endpointPort !== undefined) resolved.port = String(endpointPort);
        resolved.pathname = endpoint.path ?? "/";
        urls[name] = resolved.toString().replace(/\/$/, "");
      }
      offers.set(offer.name, { provider: manifest.id, urls });
    }
  }
  const found: Record<string, ConfiguredIntegration> = {};
  for (const use of consumer.uses ?? []) {
    const provider = offers.get(use.name);
    if (provider)
      found[use.name] = {
        ...provider,
        secret_env: `PATROL_${consumer.id.toUpperCase().replaceAll("-", "_")}_${use.secret}`,
      };
  }
  return found;
}

/** Configure a release using installed manifests and its prospective address. */
export async function configureRelease(
  deps: import("./machine.ts").MachineDeps,
  tree: string,
  url: string,
): Promise<void> {
  const { parseConfig } = await import("./config.ts");
  const { installedIds } = await import("./installed.ts");
  const { readInstalled } = await import("./machine.ts");
  const at = deps.layout;
  const manifest = readManifest(tree);
  const config = parseConfig(readFileSync(at.config, "utf8"), at.home).patrol;
  const installed: ConfigureInput["installed"] = {};
  const providers: { manifest: import("../contract/module/manifest.ts").ModuleManifest; url: string }[] = [];
  for (const id of installedIds(at)) {
    if (id === "patrol" || id === manifest.id) continue;
    const address = readInstalled(at.installed(id))?.url;
    if (!address) continue;
    installed[id] = { url: address };
    providers.push({ manifest: readManifest(at.current(id)), url: address });
  }
  installed[manifest.id] = { url };
  providers.push({ manifest, url });
  const input = buildConfigureInput(manifest.id, config, installed, resolveIntegrations(manifest, providers, config));
  await configureModule(
    deps.exec,
    tree,
    join(at.configDir, manifest.config),
    input,
    modulePortEnv(config, manifest.id),
  );
}
