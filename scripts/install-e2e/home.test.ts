import { expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ModuleManifest } from "../../contract/module/manifest.ts";
import { parseManifest } from "../../contract/module/manifest.ts";
import { installationNames } from "../../contract/runtime/index.ts";
import { parseConfig } from "../../deploy/config.ts";
import type { Exec } from "./exec.ts";
import {
  E2E_NAMESPACE,
  FAMILY_PORTS,
  freePort,
  moduleManifests,
  moduleSettings,
  planPorts,
  portConflict,
  prepareFixtureRepository,
  prepareHome,
  prepareMirror,
  runNamespace,
} from "./home.ts";

const root = join(import.meta.dir, "../..");
/** The contract's example: one offer with a port of its own (`ingest`) and one with a path only (`api`). */
const example = parseManifest(JSON.parse(readFileSync(join(root, "contract/module/example.json"), "utf8")));
const manifest = (id: string): ModuleManifest => ({ ...example, id, config: `${id}.yaml` });
const app = { appId: "123", installationId: "456", privateKey: randomBytes(32).toString("hex") };

/** A home prepared for `modules`, and the configuration the deploy would read from it. */
function prepared(modules: string[], plan = planPorts(modules.map(manifest), runNamespace())) {
  const home = mkdtempSync(join(tmpdir(), "patrol-e2e-home-"));
  prepareHome(home, modules, app, plan);
  const text = readFileSync(join(home, ".config/patrol/patrol.yaml"), "utf8");
  return { home, plan, text, config: parseConfig(text, home).patrol };
}

test("the CI home uses the selected modules, local repository, private App key and fake providers", () => {
  const { home, config, text } = prepared(["omnipatrol", "contextpatrol"]);
  try {
    const dir = join(home, ".config/patrol");
    expect(Object.keys(config.modules).sort()).toEqual(["contextpatrol", "omnipatrol"]);
    expect(text).toContain('"kind": "local"');
    expect(text).not.toContain(app.privateKey);
    expect(statSync(join(dir, "ci-app-key.pem")).mode & 0o777).toBe(0o600);
    expect(statSync(join(dir, "secrets.env")).mode & 0o777).toBe(0o600);
    const lock = join(home, ".patrol/current/omnipatrol/deployment");
    mkdirSync(lock, { recursive: true });
    writeFileSync(join(lock, "versions.lock.yaml"), 'openshell: "0.1.9"\n');
    const fake = join(home, ".patrol/bin/openshell");
    const version = Bun.spawnSync([fake, "--version"], { env: { HOME: home, PATH: "/usr/bin:/bin" } });
    expect(version.stdout.toString()).toContain("0.1.9");
    const provider = Bun.spawnSync([fake, "provider", "get", "patrol-codex"], {
      env: { HOME: home, PATH: "/usr/bin:/bin" },
    });
    expect(provider.exitCode).toBe(0);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("a release proof is recorded in the home for the deploy wrapper, and a development lane records none", () => {
  const tree = "a".repeat(40);
  const before = {
    github: process.env.GITHUB_ACTIONS,
    release: process.env.PATROL_LINUX_RELEASE,
    proof: process.env.PATROL_CHECK_PROVEN_TREE,
  };
  const restore = (key: string, value: string | undefined) => {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  };
  try {
    process.env.GITHUB_ACTIONS = "true";
    process.env.PATROL_LINUX_RELEASE = "1";
    process.env.PATROL_CHECK_PROVEN_TREE = tree;
    const { home } = prepared([]);
    try {
      const proof = join(home, ".config/patrol/check-proven.env");
      expect(readFileSync(proof, "utf8")).toBe(
        `GITHUB_ACTIONS=true\nPATROL_LINUX_RELEASE=1\nPATROL_CHECK_PROVEN_TREE=${tree}\n`,
      );
      expect(statSync(proof).mode & 0o777).toBe(0o600);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }

    process.env.PATROL_LINUX_RELEASE = "";
    const development = prepared([]);
    try {
      expect(existsSync(join(development.home, ".config/patrol/check-proven.env"))).toBe(false);
    } finally {
      rmSync(development.home, { recursive: true, force: true });
    }
  } finally {
    restore("GITHUB_ACTIONS", before.github);
    restore("PATROL_LINUX_RELEASE", before.release);
    restore("PATROL_CHECK_PROVEN_TREE", before.proof);
  }
});
test("the ports a job picks are free, distinct and none of the family's own", () => {
  const plan = planPorts([manifest("tracepatrol"), manifest("contextpatrol")], runNamespace());
  const ports = [
    plan.postgres,
    ...(plan.testPort === undefined ? [] : [plan.testPort]),
    plan.shell,
    ...Object.values(plan.modules).flatMap((module) => [module.listen, ...Object.values(module.endpoints)]),
  ];
  expect(new Set(ports).size).toBe(ports.length);
  for (const port of ports) {
    expect(FAMILY_PORTS).not.toContain(port);
    // Nor a default of the manifests: with a namespace the deploy reserves every one of them.
    expect([port, [example.listen.port, 4400].includes(port)]).toEqual([port, false]);
    // Free means free: binding it again is possible the moment this job lets it go.
    const listener = Bun.listen({ hostname: "127.0.0.1", port, socket: { data() {} } });
    expect(listener.port).toBe(port);
    listener.stop(true);
  }
  expect(freePort([55555, 55556])).not.toBe(55555);
});

test("every module gets its listen port and one per endpoint that has a port of its own", () => {
  const { config, plan, home } = prepared(["tracepatrol", "contextpatrol"]);
  try {
    // Read back through the contract's own parser: what the deploy will read is what the plan says.
    expect(config.namespace).toBe(plan.namespace);
    expect(config.postgres.port).toBe(plan.postgres);
    expect(config.postgres.test_port).toBe(plan.testPort);
    expect(config.shell.port).toBe(plan.shell);
    expect(Object.keys(config.module_ports ?? {}).sort()).toEqual(["contextpatrol", "tracepatrol"]);
    for (const id of ["tracepatrol", "contextpatrol"]) {
      const ports = config.module_ports?.[id];
      expect([id, ports?.listen]).toEqual([id, plan.modules[id]?.listen]);
      // `ingest` has a port in the manifest, so it needs one here; `api` has a path only, so it does not.
      expect([id, Object.keys(ports?.endpoints ?? {})]).toEqual([id, ["ingest"]]);
      expect([id, ports?.endpoints.ingest]).toEqual([id, plan.modules[id]?.endpoints.ingest]);
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("the base alone keeps the shape of a default installation: no namespace, no test port, two ports", () => {
  const plan = planPorts([], runNamespace());
  const { config, text, home } = prepared([], plan);
  try {
    // This is the path an operator runs in production, and the CI exercises it as it is: the family's own names.
    expect(text).not.toContain("namespace");
    expect(text).not.toContain("test_port");
    expect(text).not.toContain("module_ports");
    expect(config.namespace).toBeUndefined();
    expect(config.postgres.test_port).toBeUndefined();
    expect(config.modules).toEqual({});
    expect(Object.keys(plan.modules)).toEqual([]);
    expect(installationNames(config.namespace).postgres).toBe("patrol-postgres");
    // Two chosen ports, and nothing else: the base has never needed more than these.
    expect([config.postgres.port, config.shell.port]).toEqual([plan.postgres, plan.shell]);
    expect(new Set([plan.postgres, plan.shell]).size).toBe(2);
    for (const port of [plan.postgres, plan.shell]) expect(FAMILY_PORTS).not.toContain(port);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("the namespace is the contract's, and never the installation's own", () => {
  for (let attempt = 0; attempt < 20; attempt++) {
    const namespace = runNamespace();
    expect(namespace.startsWith(E2E_NAMESPACE)).toBe(true);
    expect(namespace).not.toBe("patrol");
    // The contract's own rule, not a copy of it: this throws for a shape it refuses.
    expect(installationNames(namespace).network).toBe(namespace);
  }
  expect(runNamespace("abc123")).toBe("e2eabc123");
});

test("a port taken between the choice and the install is named before anything is installed", async () => {
  const plan = planPorts([manifest("tracepatrol")], runNamespace());
  expect(await portConflict(plan, async () => false)).toBe(null);
  for (const [busy, named] of [
    [plan.modules.tracepatrol?.listen ?? 0, "module_ports.tracepatrol.listen"],
    [plan.modules.tracepatrol?.endpoints.ingest ?? 0, "module_ports.tracepatrol.endpoints.ingest"],
    [plan.shell, "shell.port"],
    [plan.testPort, "postgres.test_port"],
  ] as const) {
    const conflict = await portConflict(plan, async (port) => port === busy);
    expect([named, conflict]).toEqual([named, `${named}: port ${busy} is already in use`]);
  }
});

test("a module's ports come from its own manifest, read at the revision this run resolved", async () => {
  const work = mkdtempSync(join(tmpdir(), "patrol-e2e-manifests-"));
  try {
    const calls: string[] = [];
    const revision = "a".repeat(40);
    const exec: Exec = async (argv) => {
      calls.push(argv.join(" "));
      if (argv.includes("show"))
        return {
          code: 0,
          out: JSON.stringify({ ...example, id: "tracepatrol", config: "tracepatrol.yaml" }),
          err: "",
        };
      return { code: 0, out: "", err: "" };
    };
    const found = await moduleManifests({ exec, root, revisions: { tracepatrol: revision }, token: "", work });
    expect(found.map((entry) => entry.id)).toEqual(["tracepatrol"]);
    // A shallow fetch of one commit, and the manifest read out of it: no checkout, no clone of the history.
    expect(calls.some((line) => line.includes(`fetch --quiet --depth 1 origin ${revision}`))).toBe(true);
    expect(calls.some((line) => line.includes(`show ${revision}:patrol.module.json`))).toBe(true);

    // A repository that carries another module's manifest is refused, not installed under the wrong name.
    const wrong: Exec = async (argv) =>
      argv.includes("show")
        ? { code: 0, out: JSON.stringify({ ...example, id: "omnipatrol", config: "omnipatrol.yaml" }), err: "" }
        : { code: 0, out: "", err: "" };
    await expect(
      moduleManifests({ exec: wrong, root, revisions: { tracepatrol: revision }, token: "", work }),
    ).rejects.toThrow("carries the manifest of omnipatrol");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("prepareHome seeds no mirror; prepareMirror makes one with a real HEAD, without network", () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-e2e-mirror-"));
  try {
    prepareHome(home, [], app, planPorts([], runNamespace()));
    // The path the family's context module reads: `<mirrors>/<owner>__<repo>.git`. The preparation writes none:
    // the mirrors are the bridge's to sync, so the context doctor can prove waiting and then ok.
    const mirror = join(home, ".patrol", "mirrors", "patrol-ci__example.git");
    expect(existsSync(mirror)).toBe(false);
    prepareMirror(home, "patrol-ci/example");
    expect(existsSync(mirror)).toBe(true);
    const head = Bun.spawnSync(["git", "--git-dir", mirror, "rev-parse", "HEAD"]);
    expect(head.exitCode).toBe(0);
    expect(head.stdout.toString().trim()).toMatch(/^[0-9a-f]{40}$/);
    const branch = Bun.spawnSync(["git", "--git-dir", mirror, "symbolic-ref", "HEAD"]);
    expect(branch.stdout.toString().trim()).toBe("refs/heads/main");
    // The commit is reachable from the branch the module reads, not only from a detached HEAD.
    expect(Bun.spawnSync(["git", "--git-dir", mirror, "rev-parse", "refs/heads/main"]).stdout.toString().trim()).toBe(
      head.stdout.toString().trim(),
    );
    // A second preparation keeps the mirror it already has: the fixture is not rewritten under a running doctor.
    const again = prepareMirror(home, "patrol-ci/example");
    expect(Bun.spawnSync(["git", "--git-dir", again, "rev-parse", "HEAD"]).stdout.toString().trim()).toBe(
      head.stdout.toString().trim(),
    );
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("the module settings are one helper, and the Omni's backend is local and absolute", () => {
  const home = mkdtempSync(join(tmpdir(), "patrol-e2e-settings-"));
  try {
    // One helper, used by `prepareHome` and by `withModules`: the same settings wherever a module is added.
    expect(moduleSettings(["tracepatrol"], home)).toEqual({ tracepatrol: {} });
    const omni = moduleSettings(["omnipatrol"], home).omnipatrol as {
      repositories: Record<string, { backend: { kind: string; path: string; branch: string } }>;
    };
    const backend = omni.repositories["patrol-ci/example"]?.backend;
    if (backend === undefined) throw new Error("no backend for the configured repository");
    expect(backend.kind).toBe("local");
    expect(backend.branch).toBe("main");
    expect(backend.path).toBe(join(home, "repository"));
    // The repository the backend reads is a real one, with a commit on its branch.
    prepareFixtureRepository(home);
    const head = Bun.spawnSync(["git", "-C", join(home, "repository"), "rev-parse", "HEAD"]);
    expect(head.exitCode).toBe(0);
    expect(
      Bun.spawnSync(["git", "-C", join(home, "repository"), "rev-parse", "--abbrev-ref", "HEAD"])
        .stdout.toString()
        .trim(),
    ).toBe("main");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
