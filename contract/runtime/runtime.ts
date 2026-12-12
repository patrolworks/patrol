/**
 * The port every module uses to run containers, and the two engines behind it. A caller describes what it wants; the
 * adapter knows the CLI. Secrets never travel through this port: the only way to give a container a secret is an
 * environment file the engine reads from disk.
 */

/** Which engine runs the containers. `apple` is the `container` CLI, `docker` is `docker` and, by CLI compatibility, `podman`. */
export type RuntimeKind = "apple" | "docker";

/** `auto` picks by the platform the process runs on; it never guesses by host name or OS version. */
export type RuntimeChoice = "auto" | RuntimeKind;

/** What a command answered. Never carries a secret: nothing secret is passed as an argument. */
export type Result = { code: number; out: string; err: string };

/** Runs one CLI command with no inherited environment. */
export type RuntimeExec = (
  argv: readonly string[],
  options?: { stdin?: string; timeoutMs?: number },
) => Promise<Result>;

export type Mount = { source: string; target: string; readOnly?: boolean };

/** One container to create. There is no `env`: an environment file is the only way in, so nothing is logged with a secret. */
export type RunSpec = {
  name: string;
  image: string;
  /** Marks what an installation made, so only that is ever stopped or removed. */
  labels?: Record<string, string>;
  network?: string;
  /** `host:container` pairs; a host side is a loopback address, never a wildcard. */
  publish?: readonly string[];
  /** A file the engine reads the environment from; the caller writes it with mode 0600. */
  envFile?: string;
  /**
   * The `uid[:gid]` the container's process runs as. A bind mount keeps the owner it has on the host, so a private
   * file of the installation is only readable by the container when the container runs as the user that installed it.
   * Absent, the image's own user runs.
   */
  user?: string;
  mounts?: readonly Mount[];
  command?: readonly string[];
  /** CPUs the container may use. */
  cpus?: number;
  /** Memory limit in MiB. */
  memoryMb?: number;
};

export type ContainerInfo = {
  name: string;
  running: boolean;
  labels: Record<string, string>;
  /** The address of the first network, when the engine reports one. */
  address: string | null;
};

export type ResourceInfo = { name: string; labels: Record<string, string> };

export type ContainerRuntime = {
  readonly kind: RuntimeKind;
  /** The engine binary, so a message can name what was run. */
  readonly cli: string;
  /** Pulls the image unless it is already there. */
  image(reference: string): Promise<void>;
  network(name: string, options?: { subnet?: string; labels?: Record<string, string> }): Promise<void>;
  volume(name: string, options?: { labels?: Record<string, string> }): Promise<void>;
  /** Creates and starts a container, replacing one of the same name only when it is the caller's. */
  run(spec: RunSpec): Promise<void>;
  /** Runs one command inside a container. `stdin` is how a statement reaches it without becoming an argument. */
  exec(name: string, argv: readonly string[], options?: { stdin?: string }): Promise<Result>;
  /** Removes images by reference; one that is already gone is not a failure. */
  imageRemove(references: readonly string[]): Promise<void>;
  /** Removes volumes, data included: the caller asks for it and confirms. One that is already gone is not a failure. */
  volumeRemove(names: readonly string[]): Promise<void>;
  /** Builds an image from a directory (`dockerfile` when it is not the one in it). Long: the executor gets a long limit. */
  build(
    tag: string,
    context: string,
    options?: { dockerfile?: string; labels?: Record<string, string> },
  ): Promise<void>;
  /**
   * What a container printed so far, newest `tail` lines when given. Following is the caller's loop over this: a
   * container with no logs, or none at all, is a result with a non-zero code, never an exception.
   */
  logs(name: string, options?: { tail?: number }): Promise<Result>;
  /** Inspect ownership before reusing or removing a volume or network. */
  inspectVolume(name: string): Promise<ResourceInfo | null>;
  inspectNetwork(name: string): Promise<ResourceInfo | null>;
  /** Starts an existing container without changing its volume. */
  start(name: string): Promise<void>;
  stop(name: string): Promise<void>;
  /** Null when there is no such container; any other failure is a failure, never an absence. */
  inspect(name: string): Promise<ContainerInfo | null>;
  remove(name: string): Promise<void>;
};

/** The engine this platform gets with `auto`. */
export function autoKind(platform: string = process.platform): RuntimeKind {
  if (platform === "darwin") return "apple";
  if (platform === "linux") return "docker";
  throw new Error(`no container runtime is known for ${platform}: pass --runtime apple or --runtime docker`);
}

export function isRuntimeKind(value: string): value is RuntimeKind {
  return value === "apple" || value === "docker";
}

/** The label an installation puts on everything it creates, and the check that keeps it from touching somebody else's. */
export const PREFIX_LABEL = "patrol.prefix";

export function mine(info: ContainerInfo, prefix: string): boolean {
  return info.labels[PREFIX_LABEL] === prefix;
}

/** Names belonging to one installation; an absent namespace retains the established names. */
export function installationNames(namespace?: string) {
  if (namespace === "") namespace = undefined;
  if (namespace !== undefined && (!/^[a-z][a-z0-9-]{0,18}$/.test(namespace) || namespace === "patrol"))
    throw new Error(
      "namespace must start with a lowercase letter, contain only lowercase letters, digits or hyphens, and be at most 19 characters; patrol is reserved",
    );
  const prefix = namespace ?? "patrol";
  return {
    prefix,
    network: prefix,
    servicePrefix: namespace === undefined ? "" : `${prefix}-`,
    postgres: `${prefix}-postgres`,
    testDatabase: `${prefix}-db-test`,
    postgresVolume: `${prefix}_postgres`,
    tracePrefix: namespace === undefined ? "tracepatrol" : `${prefix}-tracepatrol`,
    context: namespace === undefined ? "patrol-contextpatrol" : `${prefix}-contextpatrol`,
  };
}
