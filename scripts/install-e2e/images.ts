#!/usr/bin/env bun
/**
 * One module image for the install-e2e job: the revision the workflow asked for, resolved to the commit it names, built
 * from the repository's own `Dockerfile`, started on the port the manifest listens on, and asked for its live health.
 *
 * The module is read from its public repository into a temporary folder: nothing of an installation in use is touched,
 * and no secret is involved — what the image still needs to become ready (its configuration and its database) belongs
 * to the install the job runs next, not to this proof.
 */
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readManifest } from "../../contract/module/manifest.ts";
import { type Exec, firstLine, machineExec, must } from "./exec.ts";
import type { Probe } from "./probes.ts";

export type HttpAnswer = { status: number; text: string };

export type ImageDeps = {
  exec: Exec;
  /** The patrol checkout: `modules.json` names the repository of every module. */
  root: string;
  /** Where the module is fetched and built. */
  work: string;
  log(line: string): void;
  /** The HTTP probe, so a test needs no container. */
  get?(url: string): Promise<HttpAnswer>;
  sleep?(ms: number): Promise<void>;
  waitMs?: number;
  /** The token the CI App gives the job: it reaches git as configuration in the environment, never as an argument. */
  gitToken?: string;
};

export type ImageReport = {
  id: string;
  sha: string;
  /** The tag of the image, or null when the repository carries no `Dockerfile` and the module runs on the host. */
  image: string | null;
  /** What the engine answered when the image was started; null when there was no image to start. */
  started: Probe | null;
  /** What the health probe found; null when there was no image to start. Never fatal here: see the log line. */
  health: Probe | null;
};

const HEALTH_INTERVAL_MS = 2000;
const HEALTH_WAIT_MS = 120_000;

/** The repository of one module, as `modules.json` names it. */
export function repositoryOf(root: string, id: string): string {
  const document = JSON.parse(readFileSync(join(root, "modules.json"), "utf8")) as Record<string, unknown>;
  const entry = document[id];
  const repository =
    typeof entry === "object" && entry !== null ? (entry as Record<string, unknown>).repository : undefined;
  if (typeof repository !== "string" || repository === "") throw new Error(`modules.json has no repository for ${id}`);
  return repository;
}

/**
 * The credentials of the CI App as git reads them: configuration entries in the environment, so the value never reaches
 * a command line, a URL or a log. The same key carries an empty value first, which empties the list git was handed, and
 * the header after it: a request with two `Authorization` headers is refused by the forge with a 400.
 */
export function gitAuthEnv(token: string, repository: string): Record<string, string> {
  if (token === "") return {};
  const url = new URL(repository);
  const key = `http.${url.protocol}//${url.host}/.extraheader`;
  const basic = Buffer.from(`x-access-token:${token}`).toString("base64");
  return {
    GIT_CONFIG_COUNT: "2",
    GIT_CONFIG_KEY_0: key,
    GIT_CONFIG_VALUE_0: "",
    GIT_CONFIG_KEY_1: key,
    GIT_CONFIG_VALUE_1: `AUTHORIZATION: basic ${basic}`,
  };
}

/** A commit is used as it is; a ref is asked of the repository, and has to name exactly one commit. */
export async function resolveRevision(
  exec: Exec,
  repository: string,
  revision: string,
  env: Record<string, string> = {},
): Promise<string> {
  if (/^[0-9a-f]{40}$/.test(revision)) return revision;
  const out = await must(exec, ["git", "ls-remote", repository, revision], { env });
  const commits = new Set(
    out
      .split(/\r?\n/)
      .map((line) => firstLine(line.split("\t")[0] ?? ""))
      .filter((sha) => /^[0-9a-f]{40}$/.test(sha)),
  );
  const [sha] = [...commits];
  if (sha === undefined || commits.size !== 1)
    throw new Error(`${repository} ${revision}: expected one commit, found ${commits.size}`);
  return sha;
}

export const imageTag = (id: string, sha: string): string => `patrol-install-e2e/${id}:${sha.slice(0, 12)}`;
export const containerName = (id: string): string => `patrol-install-e2e-${id}`;

/** Fetch the module at its commit, and build the image the repository describes when it has one. */
export async function proveImage(deps: ImageDeps, id: string, revision: string): Promise<ImageReport> {
  const repository = repositoryOf(deps.root, id);
  const env = gitAuthEnv(deps.gitToken ?? "", repository);
  const sha = await resolveRevision(deps.exec, repository, revision, env);
  deps.log(`module ${id} at ${sha}`);
  const checkout = join(deps.work, id);
  rmSync(checkout, { recursive: true, force: true });
  await must(deps.exec, ["git", "init", "--quiet", checkout], { env });
  await must(deps.exec, ["git", "-C", checkout, "remote", "add", "origin", repository], { env });
  await must(deps.exec, ["git", "-C", checkout, "fetch", "--quiet", "--depth", "1", "origin", sha], { env });
  await must(deps.exec, ["git", "-C", checkout, "checkout", "--quiet", "--detach", "FETCH_HEAD"], { env });
  const manifest = readManifest(checkout);
  if (manifest.id !== id) throw new Error(`the repository of ${id} carries the manifest of ${manifest.id}`);
  const dockerfile = join(checkout, "Dockerfile");
  if (!existsSync(dockerfile)) {
    const services = manifest.services.map((service) => service.name).join(", ");
    deps.log(`skip ${id}: no Dockerfile in the repository; its services run on the host (${services})`);
    return { id, sha, image: null, started: null, health: null };
  }
  const image = imageTag(id, sha);
  await must(deps.exec, ["docker", "build", "--tag", image, "--file", dockerfile, checkout]);
  deps.log(`ok image ${image}`);
  const { started, health } = await startAndProbe(deps, id, image, manifest.listen.port, manifest.health.live);
  return { id, sha, image, started, health };
}

/**
 * Start the image and ask its live health. Starting it is what this job proves; the health of a module needs what its
 * install gives it (configuration, secrets, database), so an answer that has not come yet is said and not failed.
 * The container is always taken down, and its own words explain what it printed.
 */
async function startAndProbe(
  deps: ImageDeps,
  id: string,
  image: string,
  port: number,
  live: string,
): Promise<{ started: Probe; health: Probe }> {
  const name = containerName(id);
  await deps.exec(["docker", "rm", "--force", name]);
  try {
    // The port of the module stays its own inside the container: the engine publishes a free one on the loopback.
    await must(deps.exec, ["docker", "run", "--detach", "--name", name, "--publish", `127.0.0.1::${port}`, image]);
    const started: Probe = { ok: true, detail: `container ${name} started` };
    deps.log(`ok start ${id} (container ${name})`);
    const url = `http://127.0.0.1:${await publishedPort(deps.exec, name, port)}${live}`;
    const probe = await pollLive(deps, url, async () => {
      const running = await deps.exec(["docker", "inspect", "--format", "{{.State.Running}}", name]);
      return running.code === 0 && running.out.trim() === "true";
    });
    if (probe.ok) {
      deps.log(`ok health ${id} ${url}`);
      return { started, health: probe };
    }
    const logs = await deps.exec(["docker", "logs", "--tail", "40", name]);
    const why = `${probe.detail}; the container said: ${containerReason(`${logs.out}\n${logs.err}`)}`;
    // The health of a module needs what its install gives it: the install is the package H, and this line says so.
    deps.log(`pending health ${id} ${url}: ${why} (pending the install, package H)`);
    return { started, health: { ok: false, detail: why } };
  } finally {
    await deps.exec(["docker", "rm", "--force", name]);
    await deps.exec(["docker", "image", "rm", image]);
  }
}

/** The loopback port the engine gave the container, so two modules of one runner never fight over a number. */
async function publishedPort(exec: Exec, name: string, port: number): Promise<number> {
  const out = await must(exec, ["docker", "port", name, String(port)]);
  const found = new Set(
    out
      .split(/\r?\n/)
      .map((line) => Number(/:([0-9]{1,5})$/.exec(line.trim())?.[1]))
      .filter((value) => Number.isInteger(value) && value > 0),
  );
  const [first] = [...found];
  if (first === undefined) throw new Error(`the engine published no port for ${name}`);
  return first;
}

/** What a container that is gone printed instead of starting: its own `error:` line when it has one. */
export function containerReason(output: string): string {
  const lines = output
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "");
  const error = lines.filter((line) => /^error[: ]/i.test(line)).pop();
  const reason = error ?? lines[lines.length - 1] ?? "the container printed nothing";
  return reason.slice(0, 200);
}

/** The live health of a container that has just started, until the module answers, leaves or the window closes. */
async function pollLive(deps: ImageDeps, url: string, running: () => Promise<boolean>): Promise<Probe> {
  const waitMs = deps.waitMs ?? HEALTH_WAIT_MS;
  const sleep = deps.sleep ?? ((ms: number) => Bun.sleep(ms));
  const get = deps.get ?? httpGet;
  const deadline = Date.now() + waitMs;
  let last = "no answer";
  do {
    const answer = await get(url).catch((error: unknown) => ({
      status: 0,
      text: error instanceof Error ? error.message : String(error),
    }));
    if (answer.status >= 200 && answer.status < 300) return { ok: true, detail: `GET ${url} ${answer.status}` };
    last = `GET ${url} ${answer.status === 0 ? answer.text : answer.status}`;
    if (!(await running())) return { ok: false, detail: `${last}; the container is not running` };
    if (Date.now() < deadline) await sleep(HEALTH_INTERVAL_MS);
  } while (Date.now() < deadline);
  return { ok: false, detail: last };
}

async function httpGet(url: string): Promise<HttpAnswer> {
  const response = await fetch(url, { signal: AbortSignal.timeout(5000) });
  return { status: response.status, text: (await response.text()).slice(0, 200) };
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  const [id, revision] = argv.filter((value) => !value.startsWith("--"));
  if (id === undefined) {
    console.error("usage: bun scripts/install-e2e/images.ts <module> [revision]");
    process.exit(2);
  }
  const work = mkdtempSync(join(tmpdir(), "patrol-install-e2e-images-"));
  const root = join(import.meta.dir, "../..");
  const base: Record<string, string> = {
    HOME: process.env.HOME ?? tmpdir(),
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    ...(process.env.DOCKER_HOST === undefined ? {} : { DOCKER_HOST: process.env.DOCKER_HOST }),
  };
  const token = process.env.PATROL_CI_GIT_TOKEN ?? "";
  try {
    await proveImage(
      {
        exec: machineExec(base),
        root,
        work,
        log: (line) => console.log(line),
        ...(token === "" ? {} : { gitToken: token }),
      },
      id,
      revision ?? "main",
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
