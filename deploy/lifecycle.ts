import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { ModuleManifest } from "../contract/module/manifest.ts";
import { parseConfig } from "./config.ts";
import type { Layout } from "./layout.ts";
import type { Exec } from "./machine.ts";
import { serviceName } from "./platform/host.ts";
import type { Unit } from "./platform/manager.ts";
import { modulePortEnv } from "./ports.ts";

export type LifecycleAction = Exclude<keyof ModuleManifest["lifecycle"], "drain">;

/** The loopback address the deploy gives a module: the same two variables reach its services and its own commands. */
export function addressEnv(
  manifest: ModuleManifest,
  port = manifest.listen.port,
  namespace?: string,
): Record<string, string> {
  const prefix = `PATROL_${manifest.id.toUpperCase().replaceAll("-", "_")}`;
  return {
    [`${prefix}_HOST`]: "127.0.0.1",
    [`${prefix}_PORT`]: String(port),
    ...(namespace ? { PATROL_NAMESPACE: namespace } : {}),
  };
}

/** The namespace and declared public ports given to the module's commands and services. */
export function moduleEnv(at: Layout, manifest: ModuleManifest, port = manifest.listen.port): Record<string, string> {
  if (!existsSync(at.config)) return addressEnv(manifest, port);
  const config = parseConfig(readFileSync(at.config, "utf8"), at.home).patrol;
  return { ...addressEnv(manifest, port), ...modulePortEnv(config, manifest.id) };
}

/** Commands are declared by the module and run in its release directory. */
export async function lifecycle(
  exec: Exec,
  tree: string,
  manifest: ModuleManifest,
  action: LifecycleAction,
  port = manifest.listen.port,
  namespace?: string,
  env?: Record<string, string>,
): Promise<void> {
  const command = manifest.lifecycle[action];
  if (command === undefined) return;
  const result = await exec(["sh", "-c", command], { cwd: tree, env: env ?? addressEnv(manifest, port, namespace) });
  if (result.code !== 0) throw new Error(`${manifest.id} ${action} failed${why(result)}`);
}

/** The last lines of what a failed command printed: a deploy that only says "failed" hides the cause from the operator. */
function why(result: { out: string; err: string }): string {
  const lines = (result.err.trim() || result.out.trim())
    .split(/\r?\n/)
    .map((line) => line.trim().slice(0, 200))
    .filter((line) => line !== "")
    .slice(-5);
  return lines.length === 0 ? "" : `:\n${lines.join("\n")}`;
}

/**
 * The PATH of a unit, which runs with an environment of its own: the runtime that is deploying comes first, because the
 * installation's home is not necessarily where it lives — a CI job installs under one home and deploys with the
 * runner's own runtime. What follows are the places a user install and the platform's tools are found.
 */
export function unitPath(home: string): string {
  return [
    ...new Set([
      dirname(process.execPath),
      join(home, ".bun", "bin"),
      "/opt/homebrew/bin",
      "/usr/local/bin",
      "/usr/bin",
      "/bin",
      "/usr/sbin",
      "/sbin",
    ]),
  ].join(":");
}

/** Service units receive only the non-secret loopback address chosen for this module. */
export function unitsFor(at: Layout, tree: string, manifest: ModuleManifest, port = manifest.listen.port): Unit[] {
  return manifest.services.map((service) => ({
    name: serviceName(at, `${manifest.id}-${service.name}`),
    command: "/bin/sh",
    args: ["-c", service.command],
    env: {
      HOME: at.home,
      PATH: unitPath(at.home),
      ...moduleEnv(at, manifest, port),
    },
    workdir: tree,
    keepAlive: true,
    runAtLoad: true,
    logs: join(at.logs, `${manifest.id}-${service.name}.log`),
  }));
}

export const DRAIN_TIMEOUT_MS = 10 * 60 * 1000;

/** The declared drain command receives exactly one mode and has a bounded runtime. */
export async function runDrain(
  exec: Exec,
  tree: string,
  manifest: ModuleManifest,
  mode: "on" | "off",
  log: (line: string) => void = () => {},
  port = manifest.listen.port,
  namespace?: string,
  env?: Record<string, string>,
): Promise<void> {
  const command = manifest.lifecycle.drain;
  if (command === undefined) return;
  const result = await exec(["sh", "-c", `${command} ${mode}`], {
    cwd: tree,
    timeout: DRAIN_TIMEOUT_MS,
    env: env ?? addressEnv(manifest, port, namespace),
  });
  if (result.out) log(result.out);
  if (result.err) log(result.err);
  if (result.code !== 0) throw new Error(`${manifest.id} drain ${mode} failed`);
}

/** A failed drain still gets an idempotent resume; a failed resume never masks the original error. */
export async function withDrain<T>(
  exec: Exec,
  tree: string,
  manifest: ModuleManifest,
  work: () => Promise<T>,
  log: (line: string) => void = () => {},
  namespace?: string,
  env?: Record<string, string>,
): Promise<T> {
  const command = manifest.lifecycle.drain;
  if (command === undefined) return work();
  let outcome: { ok: true; value: T } | { ok: false; error: unknown };
  try {
    await runDrain(exec, tree, manifest, "on", log, undefined, namespace, env);
    outcome = { ok: true, value: await work() };
  } catch (error) {
    outcome = { ok: false, error };
  }
  try {
    await runDrain(exec, tree, manifest, "off", log, undefined, namespace, env);
  } catch (error) {
    const detail = outcome.ok ? "" : outcome.error instanceof Error ? outcome.error.message : String(outcome.error);
    throw new Error(
      `${detail ? `${detail}; ` : ""}attention: drained (${error instanceof Error ? error.message : String(error)})`,
    );
  }
  if (!outcome.ok) throw outcome.error;
  return outcome.value;
}

/** Read the assigned loopback port from an installed module record. */
export function installedPort(url: string | undefined): number {
  const match = /^http:\/\/127\.0\.0\.1:(\d{1,5})$/.exec(url ?? "");
  const port = Number(match?.[1]);
  if (!match || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid installed module URL");
  return port;
}
