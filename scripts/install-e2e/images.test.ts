import { expect, test } from "bun:test";
import { cpSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { containerReason, gitAuthEnv, proveImage, repositoryOf, resolveRevision } from "./images.ts";
import { type Answer, type FakeExec, fakeExec } from "./testing.ts";

const SHA = "0123456789abcdef0123456789abcdef01234567";
const SHORT = SHA.slice(0, 12);
const REPOSITORY = "https://forge.invalid/example.git";
const ROOT = join(import.meta.dir, "../..");
const EXAMPLE = join(ROOT, "contract/module/example.json");
const IMAGE = `patrol-install-e2e/example:${SHORT}`;
const CONTAINER = "patrol-install-e2e-example";

/**
 * A module as the job finds it: a repository that answers `ls-remote` with one commit, and a `git init` that gives the
 * checkout the files the commit carries. No forge and no container takes part.
 */
function forge(options: { dockerfile: boolean }): {
  root: string;
  work: string;
  checkout: string;
  exec: FakeExec;
  extra(answers: Record<string, Answer>): FakeExec;
  cleanup(): void;
} {
  const root = mkdtempSync(join(tmpdir(), "patrol-install-e2e-root-"));
  const work = mkdtempSync(join(tmpdir(), "patrol-install-e2e-work-"));
  const source = mkdtempSync(join(tmpdir(), "patrol-install-e2e-source-"));
  const checkout = join(work, "example");
  writeFileSync(join(root, "modules.json"), JSON.stringify({ example: { repository: REPOSITORY } }));
  cpSync(EXAMPLE, join(source, "patrol.module.json"));
  if (options.dockerfile) writeFileSync(join(source, "Dockerfile"), "FROM scratch\n");
  const answers: Record<string, Answer> = {
    [`git ls-remote ${REPOSITORY} main`]: { out: `${SHA}\trefs/heads/main\n` },
    [`git init --quiet ${checkout}`]: {},
    [`git -C ${checkout} remote add origin ${REPOSITORY}`]: {},
    [`git -C ${checkout} fetch --quiet --depth 1 origin ${SHA}`]: {},
    [`git -C ${checkout} checkout --quiet --detach FETCH_HEAD`]: {},
    ...(options.dockerfile
      ? {
          [`docker build --tag ${IMAGE} --file ${join(checkout, "Dockerfile")} ${checkout}`]: {},
          [`docker rm --force ${CONTAINER}`]: {},
          [`docker run --detach --name ${CONTAINER} --publish 127.0.0.1::3100 ${IMAGE}`]: {},
          [`docker port ${CONTAINER} 3100`]: { out: "127.0.0.1:49153\n" },
          [`docker image rm ${IMAGE}`]: {},
        }
      : {}),
  };
  const forgeExec = (extra: Record<string, Answer> = {}): FakeExec => {
    const inner = fakeExec({ ...answers, ...extra });
    const exec = (async (argv: readonly string[], options = {}) => {
      const result = await inner(argv, options);
      if (result.code === 0 && argv[0] === "git" && argv[1] === "init") cpSync(source, checkout, { recursive: true });
      return result;
    }) as FakeExec;
    exec.calls = inner.calls;
    exec.envs = inner.envs;
    return exec;
  };
  return {
    root,
    work,
    checkout,
    exec: forgeExec(),
    extra: forgeExec,
    cleanup: () => {
      for (const dir of [root, work, source]) rmSync(dir, { recursive: true, force: true });
    },
  };
}

test("what a container said is its own error line when it has one", () => {
  expect(
    containerReason(
      "  64 | }\nerror: write /root/.config/patrol/contextpatrol.yaml first\n\nBun v1.4.0 (Linux arm64)\n",
    ),
  ).toBe("error: write /root/.config/patrol/contextpatrol.yaml first");
  expect(containerReason("\n")).toBe("the container printed nothing");
});

test("the token of the CI App is a git header in the environment, which is the only place it may travel", () => {
  const token = "test-token";
  const key = "http.https://forge.invalid/.extraheader";
  expect(gitAuthEnv("", REPOSITORY)).toEqual({});
  // Two entries of the same key: an empty value first empties the list git was given, so one header leaves the job.
  expect(gitAuthEnv(token, REPOSITORY)).toEqual({
    GIT_CONFIG_COUNT: "2",
    GIT_CONFIG_KEY_0: key,
    GIT_CONFIG_VALUE_0: "",
    GIT_CONFIG_KEY_1: key,
    GIT_CONFIG_VALUE_1: `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`,
  });
});

test("the module repositories come from modules.json", () => {
  expect(repositoryOf(ROOT, "contextpatrol")).toBe("https://github.com/patrolworks/contextpatrol");
  expect(() => repositoryOf(ROOT, "no-such-module")).toThrow("modules.json has no repository for no-such-module");
});

test("a commit is used as it is; a ref is resolved to the one commit it names", async () => {
  const exec = fakeExec({ [`git ls-remote ${REPOSITORY} main`]: { out: `${SHA}\trefs/heads/main\n` } });
  expect(await resolveRevision(exec, REPOSITORY, SHA)).toBe(SHA);
  expect(exec.calls).toEqual([]);
  expect(await resolveRevision(exec, REPOSITORY, "main")).toBe(SHA);
  expect(exec.calls).toEqual([["git", "ls-remote", REPOSITORY, "main"]]);
  const ambiguous = fakeExec({ [`git ls-remote ${REPOSITORY} main`]: { out: `${SHA}\ta\n${"b".repeat(40)}\tb\n` } });
  await expect(resolveRevision(ambiguous, REPOSITORY, "main")).rejects.toThrow("expected one commit, found 2");
});

test("a module whose repository has no Dockerfile is said, not built", async () => {
  const module = forge({ dockerfile: false });
  try {
    const lines: string[] = [];
    const report = await proveImage(
      { exec: module.exec, root: module.root, work: module.work, log: (line) => lines.push(line) },
      "example",
      "main",
    );
    expect(report).toEqual({ id: "example", sha: SHA, image: null, started: null, health: null });
    expect(lines).toEqual([
      `module example at ${SHA}`,
      "skip example: no Dockerfile in the repository; its services run on the host (example)",
    ]);
  } finally {
    module.cleanup();
  }
});

test("an image is built at the commit, started on the module's port and asked for its health", async () => {
  const module = forge({ dockerfile: true });
  try {
    const lines: string[] = [];
    const asked: string[] = [];
    const report = await proveImage(
      {
        exec: module.exec,
        root: module.root,
        work: module.work,
        log: (line) => lines.push(line),
        get: async (url) => {
          asked.push(url);
          return { status: 200, text: '{"status":"live"}' };
        },
      },
      "example",
      "main",
    );
    expect(report.image).toBe(IMAGE);
    expect(report.started).toEqual({ ok: true, detail: `container ${CONTAINER} started` });
    expect(report.health).toEqual({ ok: true, detail: "GET http://127.0.0.1:49153/health/live 200" });
    expect(asked).toEqual(["http://127.0.0.1:49153/health/live"]);
    expect(lines).toEqual([
      `module example at ${SHA}`,
      `ok image ${IMAGE}`,
      `ok start example (container ${CONTAINER})`,
      "ok health example http://127.0.0.1:49153/health/live",
    ]);
  } finally {
    module.cleanup();
  }
});

test("a container that starts and does not answer yet is pending the install, not a failure", async () => {
  const module = forge({ dockerfile: true });
  try {
    const lines: string[] = [];
    const report = await proveImage(
      {
        exec: module.extra({
          [`docker inspect --format {{.State.Running}} ${CONTAINER}`]: { out: "false\n" },
          [`docker logs --tail 40 ${CONTAINER}`]: { code: 1, err: "write example.yaml first\n" },
        }),
        root: module.root,
        work: module.work,
        log: (line) => lines.push(line),
        get: async () => ({ status: 503, text: '{"status":"unavailable"}' }),
        waitMs: 0,
      },
      "example",
      "main",
    );
    expect(report.started?.ok).toBe(true);
    expect(report.health?.ok).toBe(false);
    expect(report.health?.detail).toContain("503");
    expect(report.health?.detail).toContain("the container is not running");
    expect(report.health?.detail).toContain("write example.yaml first");
    expect(lines[lines.length - 1]).toContain("pending health example");
    expect(lines[lines.length - 1]).toContain("package H");
  } finally {
    module.cleanup();
  }
});

test("a token reaches git through the environment, and never through a command line", async () => {
  const module = forge({ dockerfile: true });
  try {
    const exec = module.exec;
    await proveImage(
      {
        exec,
        root: module.root,
        work: module.work,
        log: () => {},
        gitToken: "test-token",
        get: async () => ({ status: 200, text: "" }),
      },
      "example",
      "main",
    );
    expect(exec.calls.some((argv) => argv.join(" ").includes("test-token"))).toBe(false);
    const git = exec.envs.filter((env) => env?.GIT_CONFIG_COUNT === "2");
    expect(git.length).toBeGreaterThan(0);
    expect(exec.calls.length).toBeGreaterThan(git.length);
    for (const env of git) {
      expect(env?.GIT_CONFIG_VALUE_0).toBe("");
      expect(env?.GIT_CONFIG_VALUE_1).toContain("AUTHORIZATION: basic ");
    }
  } finally {
    module.cleanup();
  }
});

test("an image that does not build fails the proof", async () => {
  const module = forge({ dockerfile: true });
  try {
    const exec = module.extra({
      [`docker build --tag ${IMAGE} --file ${join(module.checkout, "Dockerfile")} ${module.checkout}`]: {
        code: 1,
        err: "failed to solve: bun.lock is missing\n",
      },
    });
    await expect(
      proveImage({ exec, root: module.root, work: module.work, log: () => {} }, "example", "main"),
    ).rejects.toThrow("bun.lock is missing");
  } finally {
    module.cleanup();
  }
});
