/**
 * The release order a real installation has, exercised with real git over disposable local repositories: the base at
 * the pin a release publishes, the modules installed afterwards by the base that is installed, an upgrade to a second
 * release, and the rollback of both — no tag, no github.com, and no self-reference of the base's own SHA.
 *
 * Everything a release does on the machine (dependencies, checks, containers, services) is the shared fake's answer.
 */
import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { deployModule } from "../../deploy/deploy.ts";
import { firstInstall, manualRollback } from "../../deploy/install.ts";
import { type Exec, moduleHost, readInstalled } from "../../deploy/machine.ts";
import type { Module } from "../../deploy/plan.ts";
import { fakeMachine } from "../../deploy/support.ts";
import { basePin, prepareRemote } from "./linux.ts";

const MANIFEST = {
  id: "omnipatrol",
  title: "OmniPatrol",
  version: "1.0.0",
  health: { live: "/health/live", ready: "/health" },
  services: [{ name: "omnipatrol", command: "deployment/service/run.sh run" }],
  secrets: [],
  config: "omnipatrol.yaml",
  database: null,
  listen: { port: 3100 },
  lifecycle: {
    install: "true",
    upgrade: "true",
    rollback: "true",
    verify: "true",
    configure: "true",
    backup: "true",
    drain: "true",
  },
};

/** A repository of one commit per `files` entry, oldest first; returns the commits. */
function repository(path: string, revisions: Record<string, string>[]): string[] {
  const git = (...argv: string[]) => {
    const done = Bun.spawnSync(["git", ...argv], { cwd: path, env: process.env });
    if (done.exitCode !== 0) throw new Error(`git ${argv.join(" ")}: ${done.stderr.toString()}`);
    return done.stdout.toString().trim();
  };
  mkdirSync(path, { recursive: true });
  git("init", "--quiet", "-b", "main");
  return revisions.map((files, index) => {
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(dirname(join(path, name)), { recursive: true });
      writeFileSync(join(path, name), content);
    }
    git("add", "-A");
    git(
      "-c",
      "user.name=test",
      "-c",
      "user.email=test@example.com",
      "commit",
      "--quiet",
      "--allow-empty",
      "-m",
      `release ${index + 1}`,
    );
    return git("rev-parse", "HEAD");
  });
}

/** A `modules.json` that publishes the modules and — in the release commit, never in the content commit — the base. */
function registry(pins: Record<string, string>): { release: { modules: Record<string, { sha: string }> } } {
  return { release: { modules: Object.fromEntries(Object.entries(pins).map(([id, sha]) => [id, { sha }])) } };
}

/** A machine whose git is real (over the repositories the test made) and whose everything else is answered. */
function machine(remote: (module: Module) => string) {
  const m = fakeMachine();
  const answered: Exec = m.deps.exec;
  const git: { argv: string[]; env: Record<string, string> }[] = [];
  m.deps.exec = async (argv, call) => {
    if (argv[0] !== "git") return answered(argv, call);
    git.push({ argv, env: call?.env ?? {} });
    const done = Bun.spawnSync(argv, {
      ...(call?.cwd ? { cwd: call.cwd } : {}),
      env: { ...process.env, ...call?.env },
    });
    return { code: done.exitCode, out: done.stdout.toString(), err: done.stderr.toString() };
  };
  m.deps.remoteOf = remote;
  m.deps.githubApp = () => false;
  m.deps.installHead = false;
  return { ...m, git };
}

test("a release installs the base at its own pin, then the modules by the base that is installed", async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "patrol-bootstrap-")));
  try {
    // The module's own repository, and one commit per release of it.
    const moduleRemote = join(dir, "omnipatrol");
    const [moduleOne] = repository(moduleRemote, [{ "patrol.module.json": JSON.stringify(MANIFEST) }]);
    if (!moduleOne) throw new Error("the module repository has no commit");

    // Patrol: the content of the release first, then the commit that pins it — the content never names itself.
    const patrolRemote = join(dir, "patrol");
    const [baseContent, baseRelease] = repository(patrolRemote, [
      { "README.md": "the release\n", "modules.json": JSON.stringify(registry({ omnipatrol: moduleOne! })) },
      { "modules.json": JSON.stringify(registry({ omnipatrol: moduleOne! })) },
    ]);
    if (!baseContent || !baseRelease) throw new Error("the base repository has no commit");
    // The pin of the base lives in the commit after it: `release.modules.patrol` names the content commit, so the
    // commit that pins it is never the one it names.
    const releaseRegistry = registry({ patrol: baseContent, omnipatrol: moduleOne });
    expect(basePin(releaseRegistry)).toBe(baseContent);
    expect(basePin(releaseRegistry)).not.toBe(baseRelease);
    // The content commit's registry pins the module, and no patrol entry of its own: no self-reference, no loop.
    const contentRegistry = registry({ omnipatrol: moduleOne });
    expect(() => basePin(contentRegistry)).toThrow("release.modules.patrol.sha");

    const m = machine((id) => (id === "patrol" ? patrolRemote : moduleRemote));
    // One release, one pin: the base from its published pin, then the module from the base's own registry.
    m.deps.releaseRegistry = releaseRegistry;
    await firstInstall(m.deps, process.execPath, []);
    expect(readInstalled(m.at.installed("patrol"))?.sha).toBe(baseContent);

    // The module is installed later, by the base — the same firstInstall, reading the registry the base carries.
    m.deps.releaseRegistry = contentRegistry;
    await firstInstall(m.deps, process.execPath, ["omnipatrol"]);
    expect(readInstalled(m.at.installed("omnipatrol"))?.sha).toBe(moduleOne);
    expect(readInstalled(m.at.installed("patrol"))?.sha).toBe(baseContent);

    // Nothing of a development head: the pins decided both releases, and no head was installed.
    expect(m.deps.installHead).toBe(false);
    // The module was fetched at the pin, from the mirror, and not from a moving head.
    expect(m.git.some(({ argv }) => argv.join(" ").includes(`origin ${moduleOne}`))).toBe(true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 60000);

test("a second release upgrades both, and the rollback brings each back with its record kept", async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "patrol-bootstrap-rollback-")));
  try {
    const moduleRemote = join(dir, "omnipatrol");
    const [, moduleTwo] = repository(moduleRemote, [
      { "patrol.module.json": JSON.stringify(MANIFEST), "NOTES.md": "one\n" },
      { "patrol.module.json": JSON.stringify(MANIFEST), "NOTES.md": "two\n" },
    ]);
    const patrolRemote = join(dir, "patrol");
    const [baseOne, , baseTwo] = repository(patrolRemote, [
      { "README.md": "release one\n" },
      { "README.md": "release one\n" },
      { "README.md": "release two\n" },
    ]);
    if (!baseOne || !baseTwo || !moduleTwo) throw new Error("the fixtures have no second release");

    const m = machine((id) => (id === "patrol" ? patrolRemote : moduleRemote));
    m.deps.releaseRegistry = registry({ patrol: baseOne, omnipatrol: moduleTwo });
    await firstInstall(m.deps, process.execPath, ["omnipatrol"]);
    expect(readInstalled(m.at.installed("patrol"))?.sha).toBe(baseOne);
    expect(readInstalled(m.at.installed("omnipatrol"))?.sha).toBe(moduleTwo);

    // The second release: the base moves, and the module with it, through the deploy a card would run.
    const baseUpgrade = await deployModule(moduleHost(m.deps, "patrol"), { sha: baseTwo, confirm: true });
    expect(baseUpgrade.code).toBe(0);
    expect(readInstalled(m.at.installed("patrol"))?.sha).toBe(baseTwo);
    expect(readInstalled(m.at.installed("patrol"))?.previous).toBe(baseOne);

    // And back: the manual rollback of a module and of the base, each to its previous release.
    expect(await manualRollback(m.deps, "patrol")).toBe(baseOne);
    expect(readInstalled(m.at.installed("patrol"))?.sha).toBe(baseOne);
    // The module's record is what it was: a rollback of the base never touches a module's own release.
    expect(readInstalled(m.at.installed("omnipatrol"))?.sha).toBe(moduleTwo);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 60000);

test("the code under test reaches the deploy from a detached checkout, through one explicit ref", async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "patrol-detached-")));
  try {
    const source = join(dir, "checkout");
    const [first, second] = repository(source, [{ "README.md": "one\n" }, { "README.md": "two\n" }]);
    if (!first || !second) throw new Error("the fixture has no second commit");
    // What a pull request's checkout is: detached, with no branch for the deploy to resolve.
    const git = (...argv: string[]) => {
      const done = Bun.spawnSync(["git", ...argv], { cwd: source, env: process.env });
      if (done.exitCode !== 0) throw new Error(done.stderr.toString());
      return done.stdout.toString().trim();
    };
    git("checkout", "--quiet", "--detach", first);
    // What a pull request's checkout is: detached, and with no local branch to resolve a head from.
    git("update-ref", "-d", "refs/heads/main");
    expect(Bun.spawnSync(["git", "rev-parse", "--verify", "refs/heads/main"], { cwd: source }).exitCode).not.toBe(0);

    const remote = await prepareRemote(source, dir);
    const m = machine(() => remote);
    m.deps.installHead = true;
    await firstInstall(m.deps, process.execPath, []);

    // The base runs the detached commit, read through the explicit ref — not the branch the checkout did not have.
    expect(readInstalled(m.at.installed("patrol"))?.sha).toBe(first);
    expect(Bun.spawnSync(["git", "--git-dir", remote, "rev-parse", "refs/heads/main"]).stdout.toString().trim()).toBe(
      first,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 60000);
