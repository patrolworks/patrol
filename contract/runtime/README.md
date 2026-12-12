# Container runtime

The port a module uses to run containers, and the two engines behind it. Version `1.1`.

```ts
type ContainerRuntime = {
  readonly kind: "apple" | "docker";
  readonly cli: string;
  image(reference: string): Promise<void>;
  network(name: string, options?: { subnet?: string; labels?: Record<string, string> }): Promise<void>;
  volume(name: string, options?: { labels?: Record<string, string> }): Promise<void>;
  run(spec: RunSpec): Promise<void>;
  exec(name: string, argv: readonly string[]): Promise<{ code: number; out: string; err: string }>;
  build(
    tag: string,
    context: string,
    options?: { dockerfile?: string; labels?: Record<string, string> },
  ): Promise<void>;
  logs(name: string, options?: { tail?: number }): Promise<{ code: number; out: string; err: string }>;
  inspectVolume(name: string): Promise<ResourceInfo | null>;
  inspectNetwork(name: string): Promise<ResourceInfo | null>;
  start(name: string): Promise<void>;
  stop(name: string): Promise<void>;
  inspect(name: string): Promise<ContainerInfo | null>;
  remove(name: string): Promise<void>;
};
```

`runtimeOf(choice, exec, env, platform)` is the only place that decides which engine runs:

| `choice`         | Engine                                                                                     |
| ---------------- | ------------------------------------------------------------------------------------------ |
| `apple`          | the `container` CLI (macOS)                                                                |
| `docker`         | the `docker` CLI; `PATROL_DOCKER_CLI=podman` uses `podman`, which speaks the same verbs    |
| `auto` (default) | `apple` on `darwin`, `docker` on `linux`; any other platform fails with the choice to pass |

`auto` never guesses from a host name, an OS version or the presence of a binary: a machine that wants another engine
passes `--runtime`.

## What a caller describes

`RunSpec` has no `env`: the only way to give a container a secret is `envFile`, a file the caller wrote with mode `0600`
and the engine reads from disk. Nothing secret is ever an argument, so nothing secret can appear in a log, in `ps` or in
an error message.

```ts
run({
  name: "patrol-postgres",
  image: "docker.io/library/postgres:17",
  labels: { "patrol.prefix": "patrol" },
  network: "patrol",
  publish: ["127.0.0.1:5432:5432"],
  envFile: "~/.config/patrol/postgres.env",
  mounts: [{ source: "patrol-postgres", target: "/var/lib/postgresql/data" }],
});
```

`cpus` and `memoryMb` (MiB) limit a container; a server flag (a database heap, say) belongs in `command`. A network can
carry labels, so what an installation made is marked.

A publish address is always a loopback or the runtime's own network: the port does not invent a wildcard. Mounts are
`source:target`, with `:ro` when `readOnly`.

`user` is the `uid[:gid]` the container's process runs as; absent, the image's own user runs. A bind mount keeps the
owner it has on the host, so a module that mounts a private file of the installation passes the uid of the process
that installs it: a container left as `root` is somebody else as far as a `0600` file owned by that user is concerned.
An engine that maps the host's users into the container by itself needs no `user`.

## What the adapters guarantee

- **Idempotent creation**: `image`, `network` and `volume` ask first (`inspect`) and create only what is missing.
- **Build and logs are verbs of the port**: a module builds its image and reads a container's output through `build` and `logs`,
  never with `container build` or `docker logs` of its own. `logs` answers what was printed so far (`tail` for the last
  lines); following is the caller's loop. A missing container is a non-zero result, not an exception.
- **Removing what is gone is fine**: `imageRemove` and `volumeRemove` take several names at once, ignore "not found", and
  fail on anything else. `volumeRemove` deletes data: the caller asks for it (a purge, a teardown with `--volumes`) and
  confirms first.
- **Start preserves state**: `start` starts an existing container without recreating it or its volume; the caller checks ownership before starting.
- **An absence is not a failure**: `inspect` answers `null` only for "not found"; any other failure to ask throws.
- **Only its own containers**: everything created carries `patrol.prefix=<install>`, and a caller refuses a resource of the
  same name with a different prefix (`mine`).
- **The engine is named**: every error says which CLI was run (`container …` or `docker …`), never with a secret in it.

The adapters take the executor as a parameter (`RuntimeExec`), so every test in this family runs against a fake CLI and no
test needs a container.

`installationNames(namespace)` derives the database, test database, network, volume, module and service prefixes from
one optional namespace. An empty or absent namespace retains the existing names. Explicit namespaces start with a
lowercase letter, use lowercase letters, digits and hyphens, have at most 19 characters, and cannot be `patrol`.
Callers pass `PATROL_NAMESPACE` to lifecycle commands and must inspect ownership before reusing or removing resources.
`inspectVolume` and `inspectNetwork` report labels or null for an absent resource; other inspection errors fail.
A resource is the installation's only when it carries its `patrol.prefix` label; an unlabelled or foreign homonym is
refused. Adapter inspection formats must be verified on each engine.
