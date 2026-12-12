import { appleRuntime } from "./apple.ts";
import { DOCKER_CLI_ENV, dockerRuntime } from "./docker.ts";
import type { ContainerRuntime, RuntimeChoice, RuntimeExec } from "./runtime.ts";
import { autoKind } from "./runtime.ts";

/** The port and the adapters: `runtimeOf` is the only place that decides which engine runs. */

export { appleRuntime } from "./apple.ts";
export { DOCKER_CLI_ENV, dockerRuntime } from "./docker.ts";
export type {
  ContainerInfo,
  ContainerRuntime,
  Mount,
  ResourceInfo,
  Result,
  RunSpec,
  RuntimeChoice,
  RuntimeExec,
  RuntimeKind,
} from "./runtime.ts";
export { autoKind, installationNames, isRuntimeKind, mine, PREFIX_LABEL } from "./runtime.ts";

/**
 * The engine for `choice`, with `auto` resolved by the platform. `PATROL_DOCKER_CLI` names the docker-compatible binary
 * (`podman` where docker is not installed); it is ignored by the Apple runtime, which has only one CLI.
 */
export function runtimeOf(
  choice: RuntimeChoice,
  exec: RuntimeExec,
  env: Record<string, string | undefined> = process.env,
  platform: string = process.platform,
): ContainerRuntime {
  const kind = choice === "auto" ? autoKind(platform) : choice;
  if (kind === "apple") return appleRuntime(exec);
  const cli = env[DOCKER_CLI_ENV]?.trim();
  return dockerRuntime(exec, cli || "docker");
}
