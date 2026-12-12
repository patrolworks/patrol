#!/usr/bin/env bun
import { type PatrolConfig, parsePatrolConfig } from "../contract/config/config.ts";
/**
 * What has to be true of this machine before an installation can run: the two tools every step uses, a container
 * runtime that answers, and the two loopback ports of the base — free, or already held by this installation.
 * `setup` runs these first and `--check` reports them without changing anything.
 */
import type { ContainerInfo } from "../contract/runtime/index.ts";
import { type RuntimeChoice, runtimeOf } from "../contract/runtime/index.ts";
import type { MachineDeps } from "./machine.ts";
import { readInstalled } from "./machine.ts";
import { isPortInUse, type PortProbe, postgres } from "./postgres.ts";

/** One thing the machine has to offer: `detail` says what proved it, or why it is missing. */
/** `fix` is the one thing that clears a failed prerequisite, when `patrol setup` cannot do it. */
export type Prerequisite = { id: string; title: string; ok: boolean; detail: string; fix?: string };

export type PrereqOptions = { portInUse?: PortProbe; runtime?: RuntimeChoice };

/**
 * The two ports of the base. With no `patrol.yaml` yet they are the contract's defaults, obtained by parsing a minimal
 * document: no port number is written down a second time here.
 */
export function basePorts(config: PatrolConfig | null, home: string): { postgres: number; shell: number } {
  if (config) return { postgres: config.postgres.port, shell: config.shell.port };
  const defaults = parsePatrolConfig(
    {
      version: 1,
      instance: "defaults",
      github: { owner: "defaults" },
      deploy: { operators: ["defaults"] },
      repositories: { "defaults/defaults": { operators: ["defaults"] } },
    },
    home,
  );
  return { postgres: defaults.postgres.port, shell: defaults.shell.port };
}

/** Every prerequisite, in the order `setup` states them. Nothing here changes the machine. */
export async function prerequisites(
  deps: MachineDeps,
  config: PatrolConfig | null,
  options: PrereqOptions = {},
): Promise<Prerequisite[]> {
  const at = deps.layout;
  const probe = options.portInUse ?? deps.portInUse ?? isPortInUse;
  const runtime = runtimeOf(options.runtime ?? "auto", (argv) => deps.exec([...argv]), process.env, deps.platform);
  const ports = basePorts(config, at.home);
  const component = postgres({ runtime, layout: at, port: ports.postgres, portInUse: probe });

  const tool = async (id: string, title: string, argv: readonly string[]): Promise<Prerequisite> => {
    const result = await deps.exec([...argv]);
    if (result.code !== 0) return { id, title, ok: false, detail: `${argv[0]} does not answer` };
    return { id, title, ok: true, detail: result.out.trim().split("\n")[0] || "present" };
  };

  // One question to the engine answers two checks: whether it is there at all, and whether the database port it
  // would publish is already this installation's own.
  const installedCli = (await deps.exec(["sh", "-c", `command -v ${runtime.cli}`])).code === 0;
  let inspected: ContainerInfo | null = null;
  let engineError: string | null = null;
  if (installedCli) {
    try {
      inspected = await runtime.inspect(component.container);
    } catch (error) {
      engineError = error instanceof Error ? error.message : String(error);
    }
  }

  const engine: Prerequisite = !installedCli
    ? {
        id: "runtime:container",
        title: `a container runtime (${runtime.cli}) is installed`,
        ok: false,
        detail: `no ${runtime.cli} on the PATH`,
      }
    : engineError !== null
      ? {
          id: "runtime:container",
          title: `a container runtime (${runtime.cli}) is installed`,
          ok: false,
          detail: `${runtime.cli} does not answer: ${engineError.split("\n")[0] ?? ""}`.trim(),
        }
      : {
          id: "runtime:container",
          title: `a container runtime (${runtime.cli}) is installed`,
          ok: true,
          detail: inspected === null ? `${runtime.cli} answers` : `${runtime.cli} answers, ${inspected.name} is there`,
        };

  const port = async (
    id: string,
    what: string,
    value: number,
    ours: boolean,
    oursDetail: string,
    key: string,
  ): Promise<Prerequisite> => {
    const title = `127.0.0.1:${value} is free for ${what}`;
    if (ours) return { id, title, ok: true, detail: oursDetail };
    return (await probe(value))
      ? {
          id,
          title,
          ok: false,
          detail: `another process holds 127.0.0.1:${value}`,
          fix: `set ${key} in patrol.yaml to a free port, or stop what holds ${value}`,
        }
      : { id, title, ok: true, detail: "free" };
  };

  return [
    await tool("tool:bun", "Bun runs", ["bun", "--version"]),
    await tool("tool:git", "git runs", ["git", "--version"]),
    engine,
    await port(
      "port:postgres",
      "the shared PostgreSQL",
      ports.postgres,
      inspected?.running === true,
      `the ${component.container} of this installation holds it`,
      "postgres.port",
    ),
    await port(
      "port:shell",
      "the shell",
      ports.shell,
      readInstalled(at.installed("patrol")) !== null,
      "the shell of this installation holds it",
      "shell.port",
    ),
  ];
}
