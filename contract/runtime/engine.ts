/** What both engines share: the same verbs, and the parts of the command line that do not depend on the vendor. */
import type { ContainerInfo, ResourceInfo, Result, RunSpec, RuntimeExec, RuntimeKind } from "./runtime.ts";

export type EngineOptions = {
  kind: RuntimeKind;
  cli: string;
  exec: RuntimeExec;
};

/** `--label k=v` for each one, sorted so a command is the same on every run. */
export function labels(entries: Record<string, string> | undefined): string[] {
  if (!entries) return [];
  return Object.entries(entries)
    .sort(([left], [right]) => left.localeCompare(right))
    .flatMap(([key, value]) => ["--label", `${key}=${value}`]);
}

/**
 * The `run` arguments of one container. Nothing secret is ever an argument: the environment comes from `envFile`, which
 * the caller wrote with mode 0600, and a mount is `source:target` with `:ro` when it is read-only.
 */
export function runArgs(spec: RunSpec): string[] {
  const args = ["run", "--detach", "--name", spec.name];
  if (spec.network) args.push("--network", spec.network);
  if (spec.cpus !== undefined) args.push("--cpus", String(spec.cpus));
  if (spec.memoryMb !== undefined) args.push("--memory", `${spec.memoryMb}M`);
  if (spec.user !== undefined) args.push("--user", spec.user);
  if (spec.envFile) args.push("--env-file", spec.envFile);
  for (const publish of spec.publish ?? []) args.push("--publish", publish);
  for (const mount of spec.mounts ?? [])
    args.push("--volume", `${mount.source}:${mount.target}${mount.readOnly ? ":ro" : ""}`);
  args.push(...labels(spec.labels), spec.image, ...(spec.command ?? []));
  return args;
}

/** The engine's answer to `inspect`, as this port describes a container; null when there is none. */
export async function inspectContainer(exec: RuntimeExec, cli: string, name: string): Promise<ContainerInfo | null> {
  const result = await exec([cli, "inspect", name]);
  if (result.code !== 0) {
    // `inspect` is how existence is asked: "not found" is an absence; anything else is a failure to ask.
    if (/not found|no such/i.test(`${result.err} ${result.out}`)) return null;
    throw new Error(`could not ask about the container ${name}: ${result.err.trim()}`);
  }
  const parsed = parseInspect(result.out, name);
  return parsed;
}

function record(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? Object.fromEntries(Object.entries(value))
    : null;
}

const strings = (value: unknown): Record<string, string> => {
  const of = record(value);
  if (!of) return {};
  return Object.fromEntries(
    Object.entries(of).filter((entry): entry is [string, string] => typeof entry[1] === "string"),
  );
};

/** `inspect` as this port describes a container. What the engine did not report stays out of the answer. */
export function parseInspect(out: string, name: string): ContainerInfo {
  let parsed: unknown;
  try {
    parsed = JSON.parse(out);
  } catch {
    throw new Error(`could not read the container ${name}: the engine answered with something else`);
  }
  if (!Array.isArray(parsed)) throw new Error(`could not read the container ${name}: the answer was not a list`);
  const [first] = parsed;
  const row = record(first);
  if (!row) throw new Error(`could not read the container ${name}: the answer was empty`);
  const status = record(row.status);
  const state = record(row.state) ?? record(row.State);
  const networks = Array.isArray(status?.networks) ? status.networks : [];
  const [network] = networks.map(record).filter((item) => item !== null);
  const dockerNetworks = record(record(row.NetworkSettings)?.Networks);
  const dockerAddresses = Object.values(dockerNetworks ?? {})
    .map(record)
    .filter((item) => item !== null);
  const dockerAddress = dockerAddresses
    .map((item) => item.IPAddress)
    .find((item) => typeof item === "string" && item !== "");
  const address = typeof network?.ipv4Address === "string" ? network.ipv4Address.split("/")[0] : dockerAddress;
  const label = record(row.configuration)?.labels ?? record(row.Config)?.Labels;
  const running = (status?.state ?? state?.status ?? state?.Status) === "running";
  const rawName =
    typeof row.name === "string" ? row.name : typeof row.Name === "string" ? row.Name.replace(/^\//, "") : name;
  return { name: rawName, running, labels: strings(label), address: typeof address === "string" ? address : null };
}

export function must(result: Result, what: string): Result {
  if (result.code !== 0) throw new Error(`${what}: ${result.err.trim() || `exit ${result.code}`}`);
  return result;
}

/** The arguments of `build`: the same on both engines. */
export function buildArgs(
  tag: string,
  context: string,
  options: { dockerfile?: string; labels?: Record<string, string> },
): string[] {
  const args = ["build", "-t", tag];
  if (options.dockerfile) args.push("-f", options.dockerfile);
  for (const [key, value] of Object.entries(options.labels ?? {})) args.push("--label", `${key}=${value}`);
  return [...args, context];
}

/** How long an image build may take: much more than any other verb of the port. */
export const BUILD_TIMEOUT_MS = 30 * 60 * 1000;

/** Removing what is not there is an answer, any other failure is a failure. */
export function removed(result: Result, what: string): void {
  if (result.code === 0 || /not found|no such/i.test(`${result.err} ${result.out}`)) return;
  must(result, what);
}

/** Read a volume or network without treating engine errors as absence. */
export async function inspectResource(
  exec: RuntimeExec,
  cli: string,
  kind: "volume" | "network",
  name: string,
): Promise<ResourceInfo | null> {
  const result = await exec([cli, kind, "inspect", name]);
  if (result.code !== 0) {
    if (/not found|no such/i.test(`${result.err} ${result.out}`)) return null;
    throw new Error(`could not inspect ${kind} ${name}: ${result.err.trim()}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(result.out);
  } catch {
    throw new Error(`invalid ${kind} inspection for ${name}`);
  }
  const row = record(Array.isArray(parsed) ? parsed[0] : parsed);
  if (!row) throw new Error(`invalid ${kind} inspection for ${name}`);
  const actual = typeof row.Name === "string" ? row.Name : typeof row.name === "string" ? row.name : name;
  return { name: actual, labels: strings(row.Labels ?? row.labels ?? record(row.configuration)?.labels) };
}
