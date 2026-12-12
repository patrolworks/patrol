/** The `container` CLI of Apple's runtime, on macOS. */
import { BUILD_TIMEOUT_MS, buildArgs, inspectContainer, inspectResource, must, removed, runArgs } from "./engine.ts";
import type { ContainerInfo, ContainerRuntime, Result, RunSpec, RuntimeExec } from "./runtime.ts";

export function appleRuntime(exec: RuntimeExec, cli = "container"): ContainerRuntime {
  return {
    kind: "apple",
    cli,
    async image(reference) {
      const found = await exec([cli, "image", "inspect", reference]);
      if (found.code === 0) return;
      must(await exec([cli, "image", "pull", reference]), `container image pull ${reference}`);
    },
    async network(name, options = {}) {
      const found = await exec([cli, "network", "inspect", name]);
      if (found.code === 0) return;
      const subnet = options.subnet ? ["--subnet", options.subnet] : [];
      const labels = options.labels ? Object.entries(options.labels).flatMap(([k, v]) => ["--label", `${k}=${v}`]) : [];
      must(await exec([cli, "network", "create", ...subnet, ...labels, name]), `container network create ${name}`);
    },
    async volume(name, options = {}) {
      const found = await exec([cli, "volume", "inspect", name]);
      if (found.code === 0) return;
      const labels = options.labels ? Object.entries(options.labels).flatMap(([k, v]) => ["--label", `${k}=${v}`]) : [];
      must(await exec([cli, "volume", "create", ...labels, name]), `container volume create ${name}`);
    },
    async run(spec: RunSpec) {
      must(await exec([cli, ...runArgs(spec)]), `container run ${spec.name}`);
    },
    async exec(name: string, argv: readonly string[], options?: { stdin?: string }): Promise<Result> {
      return exec([cli, "exec", name, ...argv], options);
    },
    async imageRemove(references) {
      if (references.length > 0) removed(await exec([cli, "image", "delete", ...references]), `container image delete`);
    },
    async volumeRemove(names) {
      if (names.length > 0) removed(await exec([cli, "volume", "delete", ...names]), `container volume delete`);
    },
    async build(tag, context, options = {}) {
      must(
        await exec([cli, ...buildArgs(tag, context, options)], { timeoutMs: BUILD_TIMEOUT_MS }),
        `container build ${tag}`,
      );
    },
    async logs(name, options = {}) {
      return exec([cli, "logs", ...(options.tail === undefined ? [] : ["-n", String(options.tail)]), name]);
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
      must(await exec([cli, "stop", name]), `container stop ${name}`);
    },
    async inspect(name: string): Promise<ContainerInfo | null> {
      return inspectContainer(exec, cli, name);
    },
    async remove(name) {
      must(await exec([cli, "delete", "--force", name]), `container delete ${name}`);
    },
  };
}
