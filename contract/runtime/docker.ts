/**
 * The `docker` CLI, and `podman` through it: both speak the same verbs. The binary is a parameter so a machine that
 * only has `podman` installs nothing else.
 */
import { BUILD_TIMEOUT_MS, buildArgs, inspectContainer, inspectResource, must, removed, runArgs } from "./engine.ts";
import type { ContainerInfo, ContainerRuntime, Result, RunSpec, RuntimeExec } from "./runtime.ts";

export const DOCKER_CLI_ENV = "PATROL_DOCKER_CLI";

export function dockerRuntime(exec: RuntimeExec, cli = "docker"): ContainerRuntime {
  return {
    kind: "docker",
    cli,
    async image(reference) {
      const found = await exec([cli, "image", "inspect", reference]);
      if (found.code === 0) return;
      must(await exec([cli, "pull", reference]), `${cli} pull ${reference}`);
    },
    async network(name, options = {}) {
      const found = await exec([cli, "network", "inspect", name]);
      if (found.code === 0) return;
      const subnet = options.subnet ? ["--subnet", options.subnet] : [];
      const labels = options.labels ? Object.entries(options.labels).flatMap(([k, v]) => ["--label", `${k}=${v}`]) : [];
      must(await exec([cli, "network", "create", ...subnet, ...labels, name]), `${cli} network create ${name}`);
    },
    async volume(name, options = {}) {
      const found = await exec([cli, "volume", "inspect", name]);
      if (found.code === 0) return;
      const labels = options.labels ? Object.entries(options.labels).flatMap(([k, v]) => ["--label", `${k}=${v}`]) : [];
      must(await exec([cli, "volume", "create", ...labels, name]), `${cli} volume create ${name}`);
    },
    async run(spec: RunSpec) {
      must(await exec([cli, ...runArgs(spec)]), `${cli} run ${spec.name}`);
    },
    async exec(name: string, argv: readonly string[], options?: { stdin?: string }): Promise<Result> {
      return exec([cli, "exec", name, ...argv], options);
    },
    async imageRemove(references) {
      if (references.length > 0) removed(await exec([cli, "image", "rm", ...references]), `${cli} image rm`);
    },
    async volumeRemove(names) {
      if (names.length > 0) removed(await exec([cli, "volume", "rm", ...names]), `${cli} volume rm`);
    },
    async build(tag, context, options = {}) {
      must(
        await exec([cli, ...buildArgs(tag, context, options)], { timeoutMs: BUILD_TIMEOUT_MS }),
        `${cli} build ${tag}`,
      );
    },
    async logs(name, options = {}) {
      return exec([cli, "logs", ...(options.tail === undefined ? [] : ["--tail", String(options.tail)]), name]);
    },
    async inspectVolume(name) {
      return inspectResource(exec, cli, "volume", name);
    },
    async inspectNetwork(name) {
      return inspectResource(exec, cli, "network", name);
    },
    async start(name) {
      must(await exec([cli, "start", name]), `${cli} start ${name}`);
    },
    async stop(name) {
      must(await exec([cli, "stop", name]), `${cli} stop ${name}`);
    },
    async inspect(name: string): Promise<ContainerInfo | null> {
      return inspectContainer(exec, cli, name);
    },
    async remove(name) {
      must(await exec([cli, "rm", "--force", name]), `${cli} rm ${name}`);
    },
  };
}
