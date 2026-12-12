/** A disposable CI home: one local repository, an App file, a fake harness provider, and ports of its own. */
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { parsePatrolConfig } from "../../contract/config/config.ts";
import { MANIFEST_FILE, type ModuleManifest, parseManifest } from "../../contract/module/manifest.ts";
import { installationNames } from "../../contract/runtime/index.ts";
import { isPortInUse } from "../../deploy/postgres.ts";
import { type Exec, must } from "./exec.ts";
import { gitAuthEnv, repositoryOf } from "./images.ts";

export type AppCredentials = { appId: string; installationId: string; privateKey: string };

/**
 * Every port of one installation, and — when it has modules — the namespace that keeps its names apart from any other
 * installation's. A run of the base alone has neither: it is an installation in the family's default shape.
 */
export type PortPlan = {
  namespace?: string;
  postgres: number;
  testPort?: number;
  shell: number;
  modules: Record<string, { listen: number; endpoints: Record<string, number> }>;
};

/**
 * The ports an installation of the family holds by default. The loopback is the machine's, not the user's, so a job
 * that took one of these would either fail on a port already bound or, worse, answer for the installation itself.
 * With a namespace the deploy refuses these too, `postgres.test_port`'s default included.
 */
export const FAMILY_PORTS = [3202, 3204, 3210, 3212, 4318, 5432, 55432] as const;

/** The namespace of a run of this job: recognizable, so a teardown of a run whose home is gone still finds its names. */
export const E2E_NAMESPACE = "e2e";

/** One run's own namespace, proved against the contract's rule instead of a copy of it. */
export function runNamespace(entropy: string = randomBytes(3).toString("hex")): string {
  const namespace = `${E2E_NAMESPACE}${entropy}`;
  installationNames(namespace);
  return namespace;
}

/** One loopback port nobody holds: the kernel gives it, and the family's own ports are never taken. */
export function freePort(avoid: readonly number[] = []): number {
  for (;;) {
    const listener = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
    const port = listener.port;
    listener.stop(true);
    if (!avoid.includes(port) && !(FAMILY_PORTS as readonly number[]).includes(port)) return port;
  }
}

/** The endpoints of a module that have a port of their own, and so need one of their own in a namespaced install. */
function offeredEndpoints(manifest: ModuleManifest): [string, number][] {
  const found: [string, number][] = [];
  for (const offer of manifest.offers ?? [])
    for (const [name, endpoint] of Object.entries(offer.urls))
      if (endpoint.port !== undefined) found.push([name, endpoint.port]);
  return found;
}

/**
 * Every port of one installation, free and distinct: the shared PostgreSQL's, the disposable test database's, the
 * shell's, and for each module the one it listens on plus one per endpoint its own manifest declares a port for. The
 * ports are the module's business — they come from the manifest it published, never from a copy here — and the
 * defaults a manifest declares are avoided, because with a namespace the deploy reserves them.
 */
export function planPorts(manifests: readonly ModuleManifest[], namespace: string): PortPlan {
  // No module, no namespace: the base alone keeps the names the family has always used and the two ports it has
  // always chosen. That is the shape an operator installs in production, and it is exercised here as it is.
  if (manifests.length === 0) {
    const postgres = freePort();
    return { postgres, shell: freePort([postgres]), modules: {} };
  }
  const reserved = manifests.flatMap((manifest) => [
    manifest.listen.port,
    ...offeredEndpoints(manifest).map(([, port]) => port),
  ]);
  const taken: number[] = [];
  const take = (): number => {
    const port = freePort([...reserved, ...taken]);
    taken.push(port);
    return port;
  };
  const plan: PortPlan = { namespace, postgres: take(), testPort: take(), shell: take(), modules: {} };
  for (const manifest of manifests) {
    const endpoints: Record<string, number> = {};
    for (const [name] of offeredEndpoints(manifest)) endpoints[name] = take();
    plan.modules[manifest.id] = { listen: take(), endpoints };
  }
  return plan;
}

/**
 * The plan against the loopback once more, before an hour of installing: a port the kernel handed out was free when
 * it was handed out, and this machine is not this job's alone. The answer names the key and the port, as the deploy's
 * own refusal would.
 */
export async function portConflict(
  plan: PortPlan,
  probe: (port: number) => Promise<boolean> = isPortInUse,
): Promise<string | null> {
  const entries: [string, number][] = [
    ["postgres.port", plan.postgres],
    ...(plan.testPort === undefined ? [] : ([["postgres.test_port", plan.testPort]] as [string, number][])),
    ["shell.port", plan.shell],
  ];
  for (const [id, ports] of Object.entries(plan.modules)) {
    entries.push([`module_ports.${id}.listen`, ports.listen]);
    for (const [name, value] of Object.entries(ports.endpoints))
      entries.push([`module_ports.${id}.endpoints.${name}`, value]);
  }
  for (const [key, value] of entries) if (await probe(value)) return `${key}: port ${value} is already in use`;
  return null;
}

/**
 * What each module declares, read at the revision this run resolved. A shallow fetch of the manifest and nothing else:
 * the ports and the endpoints belong to the module, and a copy of them here would be a second source that drifts.
 */
export async function moduleManifests(options: {
  exec: Exec;
  root: string;
  revisions: Record<string, string>;
  token: string;
  work: string;
}): Promise<ModuleManifest[]> {
  const found: ModuleManifest[] = [];
  for (const [id, revision] of Object.entries(options.revisions)) {
    const repository = repositoryOf(options.root, id);
    const env = gitAuthEnv(options.token, repository);
    const dir = join(options.work, id);
    rmSync(dir, { recursive: true, force: true });
    try {
      await must(options.exec, ["git", "init", "--quiet", dir], { env });
      await must(options.exec, ["git", "-C", dir, "remote", "add", "origin", repository], { env });
      await must(options.exec, ["git", "-C", dir, "fetch", "--quiet", "--depth", "1", "origin", revision], { env });
      const text = await must(options.exec, ["git", "-C", dir, "show", `${revision}:${MANIFEST_FILE}`], { env });
      const manifest = parseManifest(JSON.parse(text));
      if (manifest.id !== id) throw new Error(`the repository of ${id} carries the manifest of ${manifest.id}`);
      found.push(manifest);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  return found;
}

/** This provider answers only discovery; no sandbox or real model is ever invoked by the CI install. */
export const FAKE_HARNESS = `#!/bin/sh
set -eu
case "\${1:-} \${2:-}" in
  "--version ") awk '/^openshell:/ {gsub(/"/, "", $2); print "openshell " $2; exit}' "$HOME/.patrol/current/omnipatrol/deployment/versions.lock.yaml" ;;
  "provider list") printf 'NAME\\npatrol-agy\\npatrol-claude\\npatrol-codex\\npatrol-grok\\npatrol-opencode-go\\npatrol-ollama\\n' ;;
  "provider get") case "\${3:-}" in patrol-agy|patrol-claude|patrol-codex|patrol-grok|patrol-opencode-go|patrol-ollama) exit 0 ;; *) exit 1 ;; esac ;;
  *) echo 'fake provider: unsupported command' >&2; exit 1 ;;
esac
`;

/**
 * `app` is the GitHub App a private lane installs with; null is a public installation, which writes no secrets file at
 * all and reads every repository anonymously.
 */
/**
 * The mirror the deploy's layout gives a repository — `<mirrors>/<owner>__<repo>.git`, the path the family's context
 * module reads — as a bare repository with one commit on `main` and a HEAD that resolves it. A mirror with an unborn
 * HEAD is a real failure of a module's doctor, not something to excuse: the fixture makes a true one, with local git
 * and no network.
 */
export function prepareMirror(home: string, repository: string): string {
  const path = join(home, ".patrol", "mirrors", `${repository.replace("/", "__")}.git`);
  const run = (argv: string[], cwd?: string) => {
    const done = Bun.spawnSync(argv, {
      ...(cwd === undefined ? {} : { cwd }),
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0", HOME: home },
    });
    if (done.exitCode !== 0) throw new Error(`git ${argv.join(" ")}: ${done.stderr.toString().trim()}`);
    return done.stdout.toString().trim();
  };
  if (!existsSync(path)) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    run(["git", "init", "--quiet", "--bare", "--initial-branch=main", path]);
    // One work tree, one commit, pushed to the bare mirror: local, disposable, and never a network fetch.
    const work = join(home, ".patrol", "mirrors", ".work", repository.replace("/", "__"));
    mkdirSync(work, { recursive: true, mode: 0o700 });
    run(["git", "init", "--quiet", "--initial-branch=main", work]);
    writeFileSync(join(work, "README.md"), `# ${repository}\n`);
    run(["git", "-C", work, "add", "-A"]);
    run([
      "git",
      "-C",
      work,
      "-c",
      "user.name=patrol-ci",
      "-c",
      "user.email=patrol-ci@example.com",
      "commit",
      "--quiet",
      "--allow-empty",
      "-m",
      "fixture",
    ]);
    run(["git", "-C", work, "push", "--quiet", path, "HEAD:refs/heads/main"]);
    run(["git", "--git-dir", path, "symbolic-ref", "HEAD", "refs/heads/main"]);
    rmSync(work, { recursive: true, force: true });
  }
  // A mirror that does not resolve a commit is not a fixture: the module's doctor would be right to refuse it.
  run(["git", "--git-dir", path, "rev-parse", "HEAD"]);
  return path;
}

/**
 * The settings a module gets in the CI home, in one place: `prepareHome` writes them for the modules a case starts with,
 * and `withModules` writes them for each module it adds, so a release that installs incrementally never ends with a
 * module configured without its local backend — which is what makes a module's `pending` ask for a GitHub App.
 */
export function moduleSettings(modules: readonly string[], home: string): Record<string, Record<string, unknown>> {
  const sections: Record<string, Record<string, unknown>> = Object.fromEntries(modules.map((id) => [id, {}]));
  if (modules.includes("omnipatrol"))
    sections.omnipatrol = {
      repositories: {
        "patrol-ci/example": {
          backend: { kind: "local", path: join(home, "repository"), branch: "main", checks: {} },
        },
      },
    };
  return sections;
}

/**
 * The repository the local backend reads: a real one, with one commit on `main`, so a module that asks it for a head
 * gets one. Local git, no network, and nothing outside the home.
 */
export function prepareFixtureRepository(home: string): string {
  const path = join(home, "repository");
  if (existsSync(join(path, ".git"))) return path;
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const run = (argv: string[]) => {
    const done = Bun.spawnSync(argv, { cwd: path, env: { ...process.env, HOME: home } });
    if (done.exitCode !== 0) throw new Error(`git ${argv.join(" ")}: ${done.stderr.toString().trim()}`);
    return done.stdout.toString().trim();
  };
  run(["git", "init", "--quiet", "--initial-branch=main", path]);
  writeFileSync(join(path, "README.md"), "# patrol-ci/example\n");
  run(["git", "add", "-A"]);
  run([
    "git",
    "-c",
    "user.name=patrol-ci",
    "-c",
    "user.email=patrol-ci@example.com",
    "commit",
    "--quiet",
    "--allow-empty",
    "-m",
    "fixture",
  ]);
  return path;
}

export function prepareHome(
  home: string,
  modules: readonly string[],
  app: AppCredentials | null,
  plan: PortPlan,
): void {
  if (app !== null && (!/^[0-9]+$/.test(app.appId) || !/^[0-9]+$/.test(app.installationId) || !app.privateKey.trim()))
    throw new Error("CI App credentials are missing or invalid");
  const state = join(home, ".patrol");
  const configDir = join(home, ".config/patrol");
  const sections = moduleSettings(modules, home);
  const config = {
    version: 1,
    instance: "install-e2e",
    // A namespace of its own, when there are modules to give ports to: the names of the containers, volumes, network
    // and units of this run are then not the names of an installation, and with it the deploy insists that every port
    // is chosen rather than taken from a manifest.
    ...(plan.namespace === undefined ? {} : { namespace: plan.namespace }),
    state_dir: state,
    postgres: {
      port: plan.postgres,
      ...(plan.testPort === undefined ? {} : { test_port: plan.testPort }),
    },
    shell: { port: plan.shell },
    github: { owner: "patrol-ci" },
    deploy: { operators: ["ci"], required_checks: [] },
    repositories: { "patrol-ci/example": { operators: ["ci"], required_checks: [] } },
    ...(Object.keys(plan.modules).length === 0 ? {} : { module_ports: plan.modules }),
    modules: sections,
  };
  parsePatrolConfig(config, home);
  mkdirSync(configDir, { recursive: true, mode: 0o700 });
  mkdirSync(join(state, "bin"), { recursive: true, mode: 0o700 });
  // The check job of a release run proved one tree. It is recorded in this home because the deploy wrapper builds its
  // own minimal environment; a development lane, or a run outside Actions, records nothing and the suite runs.
  const proven = (process.env.PATROL_CHECK_PROVEN_TREE ?? "").trim();
  if (
    process.env.GITHUB_ACTIONS === "true" &&
    process.env.PATROL_LINUX_RELEASE === "1" &&
    /^[0-9a-f]{40}([0-9a-f]{24})?$/.test(proven)
  ) {
    const path = join(configDir, "check-proven.env");
    writeFileSync(path, `GITHUB_ACTIONS=true\nPATROL_LINUX_RELEASE=1\nPATROL_CHECK_PROVEN_TREE=${proven}\n`, {
      mode: 0o600,
    });
    chmodSync(path, 0o600);
  }
  if (app !== null) {
    const keyPath = join(configDir, "ci-app-key.pem");
    writeFileSync(keyPath, app.privateKey, { mode: 0o600 });
    chmodSync(keyPath, 0o600);
    writeFileSync(
      join(configDir, "secrets.env"),
      `PATROL_APP_ID=${app.appId}\nPATROL_APP_INSTALLATION=${app.installationId}\nPATROL_APP_KEY_FILE=${keyPath}\n`,
      { mode: 0o600 },
    );
  }
  writeFileSync(join(configDir, "patrol.yaml"), `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  // No mirror is seeded here: the mirrors are OmniPatrol's to write (its bridge syncs them at startup, anonymously
  // in read mode), and the ContextPatrol doctor proves the honest sequence — `waiting` before the bridge syncs,
  // `ok` after — instead of a fixture that hides a missing bridge.
  prepareFixtureRepository(home);
  const provider = join(state, "bin/openshell");
  writeFileSync(provider, FAKE_HARNESS, { mode: 0o700 });
  chmodSync(provider, 0o700);
}
