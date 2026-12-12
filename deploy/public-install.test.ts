/**
 * The install of a public repository, with real git and a disposable mirror of its own: the base and a module are
 * cloned and pinned with no credential at all. Everything a release then does on the machine — dependencies, checks,
 * containers, services — is the shared fake's answer, so what this proves is the read and the pin, and nothing that
 * needs a runtime or a service of its own.
 */
import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { firstInstall } from "./install.ts";
import { type Exec, readInstalled } from "./machine.ts";
import type { Module } from "./plan.ts";
import { fakeMachine } from "./support.ts";

/** A repository to install from: one commit on `main`, and whatever files the module needs to be read as one. */
function disposable(path: string, files: Record<string, string>): string {
  const git = (...argv: string[]) => {
    const done = Bun.spawnSync(["git", ...argv], { cwd: path, env: process.env });
    if (done.exitCode !== 0) throw new Error(`git ${argv.join(" ")}: ${done.stderr.toString()}`);
    return done.stdout.toString().trim();
  };
  mkdirSync(path, { recursive: true });
  git("init", "--quiet", "-b", "main");
  for (const [name, content] of Object.entries(files)) writeFileSync(join(path, name), content);
  git("add", "-A");
  git("-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "--quiet", "-m", "first");
  return git("rev-parse", "HEAD");
}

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
  lifecycle: { install: "true", upgrade: "true", rollback: "true", verify: "true", configure: "true" },
};

/** A public machine: git runs for real against the mirrors the test made, and everything else is answered. */
function publicMachine(remote: (module: Module) => string, options: { git?: Record<string, string> } = {}) {
  const m = fakeMachine((line) =>
    /^(container|docker) inspect patrol-postgres$/.test(line)
      ? {
          out: JSON.stringify([
            { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
          ]),
        }
      : undefined,
  );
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
  m.deps.githubApp = () => true;
  m.deps.remoteOf = remote;
  if (options.git) m.deps.gitEnv = async () => options.git as Record<string, string>;
  return { ...m, git };
}

test("a public installation reads the base anonymously, for real, and pins what it read", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-public-"));
  try {
    const source = join(dir, "patrol");
    const sha = disposable(source, { "README.md": "the base of a public installation\n" });
    const m = publicMachine(() => source, { git: { GIT_TERMINAL_PROMPT: "0" } });
    m.deps.githubApp = () => false;

    await firstInstall(m.deps, process.execPath, []);

    expect(readInstalled(m.at.installed("patrol"))?.sha).toBe(sha);
    expect(realpathSync(m.at.current("patrol"))).toBe(realpathSync(join(m.at.releases, "patrol", sha)));
    // A real checkout of the commit that was read: the pin is the tree that runs.
    expect(readFileSync(join(m.at.current("patrol"), "README.md"), "utf8")).toContain("public installation");

    // No credential reached git: what a public installation never has, it never sends. The reads that leave the machine
    // — the mirror clone and the fetch of the pin — are the ones told not to ask for one.
    const reads = m.git.filter(({ env }) => Object.keys(env).length > 0);
    expect(reads.length).toBeGreaterThan(0);
    for (const { env } of reads) {
      expect(env.GIT_CONFIG_KEY_0).toBeUndefined();
      expect(env.GIT_CONFIG_VALUE_0).toBeUndefined();
      expect(env.GIT_TERMINAL_PROMPT).toBe("0");
    }
    // The mirror is the module's remote, cloned once, and every later read is a fetch of the pin.
    expect(m.git.map(({ argv }) => argv.slice(0, 2).join(" "))).toContain("git clone");
    expect(m.git.some(({ argv }) => argv.includes("--mirror") && argv.includes(source))).toBe(true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 60000);

test("a public installation reads and installs a module the same way", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-public-module-"));
  try {
    const sha = disposable(join(dir, "omnipatrol"), {
      "patrol.module.json": JSON.stringify(MANIFEST),
      "README.md": "a module of a public installation\n",
    });
    const m = publicMachine(() => join(dir, "omnipatrol"), { git: { GIT_TERMINAL_PROMPT: "0" } });
    m.deps.githubApp = () => false;

    await firstInstall(m.deps, process.execPath, ["omnipatrol"]);

    const state = readInstalled(m.at.installed("omnipatrol"));
    expect(state?.sha).toBe(sha);
    expect(state?.url).toBe("http://127.0.0.1:3100");
    for (const { env } of m.git.filter(({ env }) => Object.keys(env).length > 0))
      expect(env.GIT_CONFIG_VALUE_0).toBeUndefined();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 60000);

test("a private installation still reads with the App, and says so when a repository is private", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-private-"));
  try {
    const sha = disposable(join(dir, "patrol"), { "README.md": "a private installation\n" });
    const header = "Authorization: Basic t-1";
    const m = publicMachine(() => join(dir, "patrol"), {
      git: {
        GIT_TERMINAL_PROMPT: "0",
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "http.extraHeader",
        GIT_CONFIG_VALUE_0: header,
      },
    });
    m.deps.githubApp = () => true;

    await firstInstall(m.deps, process.execPath, []);

    expect(readInstalled(m.at.installed("patrol"))?.sha).toBe(sha);
    const reads = m.git.filter(({ env }) => Object.keys(env).length > 0);
    expect(reads.length).toBeGreaterThan(0);
    expect(reads.every(({ env }) => env.GIT_CONFIG_VALUE_0 === header)).toBe(true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 60000);

test("a repository the anonymous read cannot reach is named as one that needs the App", async () => {
  const m = publicMachine(() => "/nonexistent/patrol.git", { git: { GIT_TERMINAL_PROMPT: "0" } });
  m.deps.githubApp = () => false;
  await expect(firstInstall(m.deps, process.execPath, [])).rejects.toThrow(
    "is read anonymously, as a public installation reads: a private repository needs the GitHub App in the secrets file",
  );

  const private_ = publicMachine(() => "/nonexistent/patrol.git", { git: { GIT_TERMINAL_PROMPT: "0" } });
  private_.deps.githubApp = () => true;
  await expect(firstInstall(private_.deps, process.execPath, [])).rejects.not.toThrow("read anonymously");
});
