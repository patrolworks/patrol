/** Install and rollback modules by the manifest in each selected release. */
import { existsSync, mkdirSync, readFileSync, readlinkSync, rmSync } from "node:fs";
import { join } from "node:path";
import { readManifest } from "../contract/module/manifest.ts";
import { installationNames, mine, runtimeOf } from "../contract/runtime/index.ts";
import { parseConfig, readNamespace, readPostgresPort } from "./config.ts";
import { configureRelease } from "./configure.ts";
import { pairCredentials, unpairCredentials } from "./credentials.ts";
import { backupModule, installDatabases, provisionModule, purgeModule } from "./databases.ts";
import { testDatabase } from "./db.ts";
import { gitRead } from "./git-retry.ts";
import { installedIds } from "./installed.ts";
import { installedPort, moduleEnv, unitsFor, withDrain } from "./lifecycle.ts";
import { type MachineDeps, moduleHost, point, readInstalled, writeInstalled } from "./machine.ts";
import { moduleRuntime } from "./module-runtime.ts";
import { installedPairModules, pairModules } from "./pairing.ts";
import { MODULES, type Module } from "./plan.ts";
import { serviceManager, serviceName, serviceRef } from "./platform/host.ts";
import {
  assertUnchangedPorts,
  configuredPorts,
  PORT_RELEASE_INSTALL_MS,
  PORT_RELEASE_REMOVE_MS,
  type PortRecord,
  portOwnership,
  validatePorts,
  waitForRelease,
} from "./ports.ts";
import { isPortInUse } from "./postgres.ts";
import { lockedSha } from "./release.ts";
import { services } from "./services.ts";
import { refreshShell } from "./shell-config.ts";

const registry = JSON.parse(readFileSync(join(import.meta.dir, "..", "modules.json"), "utf8")) as Record<
  string,
  { repository?: string }
>;
export const repository = (module: Module) => {
  const url = registry[module]?.repository;
  if (!url?.startsWith("https://github.com/")) throw new Error(`No repository for ${module}`);
  return url.slice("https://github.com/".length).replace(/\.git$/, "");
};

/**
 * Where a module is read from: its published repository, or — `PATROL_INSTALL_REMOTE_<ID>` — a checkout of the same
 * code. The second is how a development lane installs the revision it is testing without publishing it first; a
 * public installation has no such variable and keeps reading `github.com` anonymously.
 */
export function remoteFor(module: Module, env: Record<string, string | undefined>): string {
  const given = env[`PATROL_INSTALL_REMOTE_${module.toUpperCase()}`]?.trim();
  return given === undefined || given === "" ? `https://github.com/${repository(module)}.git` : given;
}

/** Always create the base, then install only explicitly selected modules. */
export async function firstInstall(deps: MachineDeps, bun: string, requested: readonly Module[] = []): Promise<void> {
  for (const id of requested)
    if (id === "patrol" || !MODULES.includes(id)) throw new Error(`Unknown optional module ${id}`);
  const at = deps.layout;
  if (!existsSync(at.config)) throw new Error("Configure patrol.yaml before installation");
  const config = parseConfig(readFileSync(at.config, "utf8"), at.home);
  const postgresPort = readPostgresPort(at.config);
  const chosen = ["patrol", ...new Set(requested)];
  for (const id of Object.keys(config.patrol.modules))
    if (!chosen.includes(id) && !readInstalled(at.installed(id)))
      throw new Error(`module ${id} is configured but not installed`);
  const pins = new Map(
    chosen
      .filter((id) => !readInstalled(at.installed(id)))
      .map((id) => [id, lockedSha(deps.releaseRegistry ?? registry, id, deps.installHead === true)]),
  );
  if (config.patrol.namespace !== undefined || config.patrol.module_ports !== undefined) {
    const requestedPorts = configuredPorts(config.patrol);
    for (const id of installedIds(at)) {
      const state = readInstalled(at.installed(id));
      if (!state) continue;
      if (!state.ports) throw new Error(`${id}: installed ports are not recorded; use a separate installation home`);
      assertUnchangedPorts(state.ports, config.patrol.namespace ?? "", requestedPorts, false);
    }
  }
  for (const dir of [at.root, at.releases, at.logs, at.configDir]) mkdirSync(dir, { recursive: true, mode: 0o700 });
  mkdirSync(join(config.stateDir, "mirrors"), { recursive: true, mode: 0o700 });
  const owns = async (key: string, value: number): Promise<boolean> => {
    const id = key.startsWith("module_ports.") ? key.split(".")[1] : "patrol";
    if (!id) return false;
    const state = readInstalled(at.installed(id));
    const live = async () => {
      if (key === "postgres.port" || key === "postgres.test_port") {
        const runtime = runtimeOf("auto", (argv) => deps.exec([...argv]), process.env, deps.platform);
        const test = testDatabase(at);
        const name = key === "postgres.port" ? installationNames(config.patrol.namespace).postgres : test.name;
        const info = await runtime.inspect(name);
        const prefix = key === "postgres.port" ? installationNames(config.patrol.namespace).prefix : test.owner;
        return !!info && info.name === name && info.running && mine(info, prefix);
      }
      const manager = serviceManager(deps);
      if (key === "shell.port") return manager.running(serviceRef(serviceName(at, "shell")));
      const tree = at.current(id);
      if (!existsSync(tree)) return false;
      const units = unitsFor(at, tree, readManifest(tree), state?.url ? Number(new URL(state.url).port) : undefined);
      if (!units.length) return false;
      return (await Promise.all(units.map((unit) => manager.running(unit)))).every(Boolean);
    };
    return portOwnership(state?.ports, config.patrol.namespace ?? "", key, value, live);
  };
  /** A port an installation record still names: the one thing this side can say about a port that is not free. */
  const recordedHolder = async (key: string, value: number): Promise<string | null> => {
    for (const id of installedIds(at)) {
      const state = readInstalled(at.installed(id));
      for (const [otherKey, otherValue] of Object.entries(state?.ports?.values ?? {}))
        if (otherValue === value) return otherKey === key ? `the record of ${id}` : `${id} (${otherKey})`;
    }
    return null;
  };
  const release = {
    timeoutMs: PORT_RELEASE_INSTALL_MS,
    ...(deps.now ? { now: deps.now } : {}),
    ...(deps.sleep ? { sleep: deps.sleep } : {}),
    describe: recordedHolder,
  };
  let validated: Record<string, number> = {};
  const prepared = new Map<string, string>();
  const prepare = async (module: string): Promise<string> => {
    const cached = prepared.get(module);
    if (cached) return cached;
    const remote = deps.remoteOf?.(module) ?? remoteFor(module, process.env);
    const env = await deps.gitEnv();
    if (!existsSync(at.mirror(module))) {
      try {
        // A read of a public repository is retried while GitHub refuses it for a moment; the mirror of a failed attempt
        // does not survive to the next one.
        await gitRead(
          { exec: deps.exec, ...(deps.sleep ? { sleep: deps.sleep } : {}) },
          ["git", "clone", "--quiet", "--mirror", remote, at.mirror(module)],
          { env, fresh: at.mirror(module) },
        );
      } catch (error) {
        // Whose fault it is matters: a public installation hears what an anonymous reader can and cannot reach.
        if (deps.githubApp?.() === false)
          throw new Error(
            `${error instanceof Error ? error.message : String(error)}\n${module} is read anonymously, as a public installation reads: a private repository needs the GitHub App in the secrets file`,
          );
        throw error;
      }
    }
    const host = moduleHost(deps, module);
    const pinned = pins.get(module);
    const sha = pinned ?? (await host.target());
    if (pinned)
      await gitRead(
        { exec: deps.exec, ...(deps.sleep ? { sleep: deps.sleep } : {}) },
        ["git", "--git-dir", at.mirror(module), "fetch", "origin", pinned],
        { env },
      );
    await host.prepare(sha);
    prepared.set(module, sha);
    return sha;
  };
  if (config.patrol.namespace !== undefined || config.patrol.module_ports !== undefined) {
    const { module_ports: _modulePorts, ...baseConfig } = config.patrol;
    await validatePorts(baseConfig, [], deps.portInUse ?? isPortInUse, owns, release);
    const ids = [...new Set([...installedIds(at).filter((id) => id !== "patrol"), ...requested])];
    for (const id of Object.keys(config.patrol.module_ports ?? {}))
      if (!ids.includes(id)) throw new Error(`module_ports.${id}: module is not selected or installed`);
    const manifests = [];
    for (const id of ids) {
      const installed = readInstalled(at.installed(id));
      const tree = installed ? at.current(id) : join(at.releases, id, await prepare(id));
      const manifest = readManifest(tree);
      if (manifest.id !== id) throw new Error(`Manifest id does not match ${id}`);
      manifests.push(manifest);
    }
    validated = await validatePorts(config.patrol, manifests, deps.portInUse ?? isPortInUse, owns, release);
    for (const id of installedIds(at)) {
      const state = readInstalled(at.installed(id));
      if (state?.ports) assertUnchangedPorts(state.ports, config.patrol.namespace ?? "", validated);
    }
  }
  const recordFor = (id: string): PortRecord | undefined => {
    if (config.patrol.namespace === undefined && config.patrol.module_ports === undefined) return undefined;
    const values = Object.fromEntries(
      Object.entries(validated).filter(([key]) =>
        id === "patrol" ? !key.startsWith("module_ports.") : key.startsWith(`module_ports.${id}.`),
      ),
    );
    return { version: 1, namespace: config.patrol.namespace ?? "", values };
  };
  await installDatabases(deps);
  for (const module of chosen) {
    if (readInstalled(at.installed(module))) continue;
    const sha = await prepare(module);
    const tree = join(at.releases, module, sha);
    const record = recordFor(module);
    if (module === "patrol") {
      point(at.current(module), tree);
      writeInstalled(at.installed(module), { sha, previous: null, ...(record ? { ports: record } : {}) });
      await refreshShell(deps, false);
      for (const unit of services(at, bun)) await serviceManager(deps).install(unit);
      continue;
    }
    const manifest = readManifest(tree);
    if (manifest.id !== module) throw new Error(`Manifest id does not match ${module}`);
    const listenPort = config.patrol.module_ports?.[module]?.listen ?? manifest.listen.port;
    const url = `http://127.0.0.1:${listenPort}`;
    if (listenPort === config.patrol.shell.port || listenPort === postgresPort)
      throw new Error(`Port ${listenPort} is already used by the base`);
    for (const other of installedIds(at))
      if (other !== module && readInstalled(at.installed(other))?.url === url)
        throw new Error(`Port ${listenPort} is already used by ${other}`);
    if (manifest.database === "postgres") await provisionModule(deps, module);
    pairCredentials(at, manifest);
    const runtime = moduleRuntime(at, deps.exec, serviceManager(deps), module, deps.log, listenPort);
    try {
      await pairModules(deps, installedPairModules(deps, { manifest, tree, url }), {
        only: module,
        forceConsumer: module,
        skipRestart: module,
      });
      if (!manifest.uses?.length) await configureRelease(deps, tree, url);
      await runtime.install(tree);
      point(at.current(module), tree);
      await runtime.verify(tree);
    } catch (error) {
      try {
        await runtime.remove(tree);
      } catch (cleanup) {
        unpairCredentials(at, module);
        throw new Error(
          `${error instanceof Error ? error.message : String(error)}; cleanup failed: ${cleanup instanceof Error ? cleanup.message : String(cleanup)}`,
        );
      }
      unpairCredentials(at, module);
      if (existsSync(at.current(module))) rmSync(at.current(module), { force: true });
      throw error;
    }
    writeInstalled(at.installed(module), { sha, previous: null, url, ...(record ? { ports: record } : {}) });
    await pairModules(deps, installedPairModules(deps), {
      exclude: module,
      affected: (manifest.offers ?? []).map((offer) => offer.name),
    });
    await refreshShell(deps, true);
  }
  await pairModules(deps, installedPairModules(deps));
}

/** Return to the previous release, draining and resuming the selected module. */
export async function manualRollback(deps: MachineDeps, module: Module): Promise<string> {
  const at = deps.layout;
  const state = readInstalled(at.installed(module));
  if (!state?.previous) throw new Error(`there is no previous version of ${module} to go back to`);
  const prior = join(at.releases, module, state.previous);
  if (!existsSync(prior)) throw new Error("Previous release is unavailable");
  if (module === "patrol") {
    const current = readlinkSync(at.current(module));
    point(at.current(module), prior);
    try {
      const manager = serviceManager(deps);
      const shellUnit = serviceRef(serviceName(deps.layout, "shell"));
      if (manager.installed(shellUnit)) await manager.restart(shellUnit);
    } catch (error) {
      point(at.current(module), current);
      throw error;
    }
    writeInstalled(at.installed(module), { sha: state.previous, previous: null });
    return state.previous;
  }
  const current = readlinkSync(at.current(module));
  const manifest = readManifest(current);
  const port = installedPort(state.url);
  const runtime = moduleRuntime(at, deps.exec, serviceManager(deps), module, deps.log, port);
  try {
    await withDrain(
      deps.exec,
      current,
      manifest,
      async () => {
        await runtime.backup(current);
        if (manifest.database === "postgres") await backupModule(deps, module);
        try {
          await runtime.rollback(current);
          point(at.current(module), prior);
          for (const unit of unitsFor(at, prior, readManifest(prior), port)) await serviceManager(deps).install(unit);
          await runtime.verify(prior);
          writeInstalled(at.installed(module), { ...state, sha: state.previous ?? "", previous: null });
        } catch (error) {
          point(at.current(module), current);
          for (const unit of unitsFor(at, current, manifest, port)) await serviceManager(deps).install(unit);
          throw error;
        }
      },
      deps.log,
      readNamespace(deps.layout.config, deps.layout.home),
      moduleEnv(deps.layout, manifest, port),
    );
  } catch (error) {
    if (error instanceof Error && error.message.includes("attention: drained"))
      writeInstalled(at.installed(module), { ...(readInstalled(at.installed(module)) ?? state), attention: "drained" });
    throw error;
  }
  return state.previous;
}

export async function removeModule(
  deps: MachineDeps,
  module: Module,
  options: { purge?: boolean; confirm?: boolean } = {},
): Promise<void> {
  if (options.purge && !options.confirm) throw new Error("Purge requires explicit confirmation");
  if (module === "patrol" || !MODULES.includes(module))
    throw new Error("Only an installed optional module can be removed");
  const at = deps.layout;
  const installed = readInstalled(at.installed(module));
  if (!installed) throw new Error(`${module} is not installed`);
  const tree = at.current(module);
  const manifest = readManifest(tree);
  const port = installed.url ? installedPort(installed.url) : manifest.listen.port;
  const runtime = moduleRuntime(at, deps.exec, serviceManager(deps), module, deps.log, port);
  await runtime.remove(tree);
  // The unit is gone, but a container it started may still be stopping — and a port is only free when it is free.
  // The module's own ports are the ones its record named; an installation without a namespace has at least its listen
  // port and the endpoints its manifest declares.
  const released: { key: string; value: number }[] = [];
  if (installed.ports) {
    for (const [key, value] of Object.entries(installed.ports.values))
      if (key.startsWith(`module_ports.${module}.`)) released.push({ key, value });
  }
  if (released.length === 0) {
    const configured = existsSync(at.config)
      ? parseConfig(readFileSync(at.config, "utf8"), at.home).patrol.module_ports?.[module]
      : undefined;
    if (configured) {
      released.push({ key: `module_ports.${module}.listen`, value: configured.listen });
      for (const [name, value] of Object.entries(configured.endpoints))
        released.push({ key: `module_ports.${module}.endpoints.${name}`, value });
    } else {
      released.push({ key: `module_ports.${module}.listen`, value: port });
      for (const offer of manifest.offers ?? [])
        for (const [name, endpoint] of Object.entries(offer.urls))
          if (endpoint.port !== undefined)
            released.push({ key: `module_ports.${module}.endpoints.${name}`, value: endpoint.port });
    }
  }
  await waitForRelease(released, deps.portInUse ?? isPortInUse, {
    timeoutMs: PORT_RELEASE_REMOVE_MS,
    ...(deps.now ? { now: deps.now } : {}),
    ...(deps.sleep ? { sleep: deps.sleep } : {}),
  });
  if (options.purge) {
    await runtime.purge(tree);
    if (manifest.database === "postgres") await purgeModule(deps, module);
    rmSync(join(at.configDir, `${module}-secrets.env`), { force: true });
  }
  unpairCredentials(at, module);
  rmSync(at.installed(module));
  rmSync(tree, { force: true });
  await pairModules(deps, installedPairModules(deps), { affected: (manifest.offers ?? []).map((offer) => offer.name) });
  await refreshShell(deps, true);
}

/** Rotate declared shell-paired credentials for an installed module, refresh its runtime, and restart the shell. */
export async function rotateModule(deps: MachineDeps, module: Module): Promise<number> {
  if (module === "patrol" || !MODULES.includes(module))
    throw new Error("Only an installed optional module can rotate credentials");
  const at = deps.layout;
  const installed = readInstalled(at.installed(module));
  if (!installed) throw new Error(`${module} is not installed`);
  const tree = at.current(module);
  const manifest = readManifest(tree);
  const { paired } = pairCredentials(at, manifest, { rotate: true });
  if (paired === 0 && !manifest.offers?.length) return 0;
  const port = installed.url ? installedPort(installed.url) : manifest.listen.port;
  const manager = serviceManager(deps);
  const runtime = moduleRuntime(at, deps.exec, manager, module, deps.log, port);
  await runtime.upgrade(tree);
  await runtime.verify(tree);
  await pairModules(deps, installedPairModules(deps), {
    forceProvider: module,
    exclude: module,
    affected: (manifest.offers ?? []).map((offer) => offer.name),
  });
  const shellUnit = serviceRef(serviceName(deps.layout, "shell"));
  if (manager.installed(shellUnit)) await manager.restart(shellUnit);
  return paired;
}
