import { expect, test } from "bun:test";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { TEST_CONTAINER, TEST_PORT, testDatabase, testUrl } from "../db.ts";
import { moduleHost } from "../machine.ts";
import { fakeMachine, NEW, OLD } from "../support.ts";

test("git credentials travel in the environment, not arguments", async () => {
  const m = fakeMachine((line) => (line.includes("rev-parse") ? { out: `${NEW}\n` } : undefined));
  m.installed("example", OLD);
  expect(await moduleHost(m.deps, "example").target()).toBe(NEW);
  expect(m.calls[0]?.env).toEqual({ GIT_CONFIG_VALUE_0: "secret-header" });
  expect(m.lines().join()).not.toContain("secret-header");
});

test("prepared releases are checked and incomplete releases are removed", async () => {
  const m = fakeMachine((line) => (line.startsWith("bun run check") ? { code: 1, out: "check failed" } : undefined));
  await expect(moduleHost(m.deps, "example").prepare(NEW)).rejects.toThrow("check failed");
  expect(existsSync(m.release("example", NEW))).toBe(false);
});

test("a release with an incompatible matrix is refused before dependency installation", async () => {
  const m = fakeMachine();
  m.deps.matrix = () => "incompatible contract";
  await expect(moduleHost(m.deps, "example").prepare(NEW)).rejects.toThrow("incompatible contract");
  expect(m.lines().some((line) => line.startsWith("bun install"))).toBe(false);
});

test("a previously prepared release can be reused after an interrupted installation", async () => {
  const m = fakeMachine((line) => (line.includes("rev-parse HEAD") ? { out: `${NEW}\n` } : undefined));
  const host = moduleHost(m.deps, "example");
  await host.prepare(NEW);
  await host.prepare(NEW);
  expect(m.lines().filter((line) => line.startsWith("git clone"))).toHaveLength(1);
});

test("patrol host builds apps/shell on prepare and restarts the shell unit on install and revert", async () => {
  const m = fakeMachine((line) => (line.includes("rev-parse HEAD") ? { out: `${NEW}\n` } : undefined));
  m.installed("patrol", OLD);
  const plist = join(m.home, "Library/LaunchAgents/com.patrol.shell.plist");
  mkdirSync(join(m.home, "Library/LaunchAgents"), { recursive: true });
  writeFileSync(plist, "placeholder");
  const host = moduleHost(m.deps, "patrol");
  await host.prepare(NEW);
  expect(
    m
      .lines()
      .some((line) => line.startsWith("bun run --cwd apps/shell build") && line.includes(`/releases/patrol/${NEW})`)),
  ).toBe(true);
  const beforeInstall = m.lines().length;
  await host.install(NEW);
  expect(
    m
      .lines()
      .slice(beforeInstall)
      .some((line) => line.includes("kickstart -k") && line.includes("com.patrol.shell")),
  ).toBe(true);
  const beforeRevert = m.lines().length;
  await host.revert();
  expect(
    m
      .lines()
      .slice(beforeRevert)
      .some((line) => line.includes("kickstart -k") && line.includes("com.patrol.shell")),
  ).toBe(true);
});

test("prepare starts patrol-db-test, passes PATROL_TEST_POSTGRES_URL to bun run check only, and tears it down", async () => {
  let dbRunning = false;
  const logs: string[] = [];
  const m = fakeMachine((line) => {
    if (line.startsWith("container inspect ")) {
      return dbRunning
        ? {
            out: JSON.stringify([
              {
                name: TEST_CONTAINER,
                configuration: { labels: { "patrol.prefix": testDatabase(m.at).owner } },
                status: { state: "running" },
              },
            ]),
          }
        : { code: 1, err: "not found" };
    }
    if (line.includes(`container run --detach --name ${TEST_CONTAINER}`)) dbRunning = true;
    if (line.startsWith(`container stop ${TEST_CONTAINER}`)) dbRunning = false;
    return undefined;
  });
  m.deps.log = (line) => logs.push(line);

  await moduleHost(m.deps, "patrol").prepare(NEW);

  const lines = m.lines();
  const url = testUrl(m.at);
  expect(url).toMatch(new RegExp(`^postgres://postgres:[0-9a-f]{32}@127\\.0\\.0\\.1:${TEST_PORT}/postgres$`));
  const upIdx = lines.findIndex((line) => line.includes(`container run --detach --name ${TEST_CONTAINER}`));
  const readyIdx = lines.findIndex((line) => line.includes(`container exec ${TEST_CONTAINER} pg_isready`));
  const checkIdx = lines.findIndex((line) => line.startsWith("bun run check"));
  const stopIdx = lines.findIndex((line) => line.startsWith(`container stop ${TEST_CONTAINER}`));
  const deleteIdx = lines.findIndex((line) => line.startsWith(`container delete --force ${TEST_CONTAINER}`));
  expect(upIdx).toBeGreaterThan(-1);
  expect(readyIdx).toBeGreaterThan(upIdx);
  expect(checkIdx).toBeGreaterThan(readyIdx);
  expect(stopIdx).toBeGreaterThan(checkIdx);
  expect(deleteIdx).toBeGreaterThan(stopIdx);

  const installCall = m.calls.find((call) => call.line.startsWith("bun install"));
  const checkCall = m.calls[checkIdx];
  const buildCall = m.calls.find((call) => call.line.startsWith("bun run --cwd apps/shell build"));
  expect(installCall?.env).toEqual({});
  expect(checkCall?.env).toEqual({ PATROL_TEST_POSTGRES_URL: url ?? "" });
  expect(buildCall?.env).toEqual({});

  const secret = url?.split(":")[2]?.split("@")[0] ?? "";
  expect(secret.length).toBeGreaterThan(20);
  expect(lines.join("\n")).not.toContain(secret);
  expect(logs.join("\n")).not.toContain(secret);
});

test("prepare tears down patrol-db-test and scrubs the URL even when bun run check fails", async () => {
  let dbRunning = false;
  let capturedUrl = "";
  const m = fakeMachine((line) => {
    if (line.startsWith("container inspect ")) {
      return dbRunning
        ? {
            out: JSON.stringify([
              {
                name: TEST_CONTAINER,
                configuration: { labels: { "patrol.prefix": testDatabase(m.at).owner } },
                status: { state: "running" },
              },
            ]),
          }
        : { code: 1, err: "not found" };
    }
    if (line.includes(`container run --detach --name ${TEST_CONTAINER}`)) {
      dbRunning = true;
      capturedUrl = testUrl(m.at) ?? "";
    }
    if (line.startsWith(`container stop ${TEST_CONTAINER}`)) dbRunning = false;
    if (line.startsWith("bun run check")) {
      return { code: 1, out: `check failed against ${capturedUrl}` };
    }
    return undefined;
  });

  let thrown: unknown;
  const printed: string[] = [];
  const original = console.log;
  console.log = (...args: unknown[]) => printed.push(args.map(String).join(" "));
  try {
    await moduleHost(m.deps, "example").prepare(NEW);
  } catch (error) {
    thrown = error;
  } finally {
    console.log = original;
  }
  expect(thrown).toBeInstanceOf(Error);
  const message = (thrown as Error).message;
  expect(message).toContain("check failed");
  expect(capturedUrl).not.toBe("");
  expect(message).not.toContain(capturedUrl);
  const secret = capturedUrl.split(":")[2]?.split("@")[0] ?? "";
  expect(message).not.toContain(secret);
  // The whole output is printed for a failed check, and it is masked before it reaches the log.
  expect(printed.join("\n")).toContain("check failed");
  expect(printed.join("\n")).not.toContain(capturedUrl);
  expect(printed.join("\n")).not.toContain(secret);
  expect(m.lines().some((line) => line.startsWith(`container delete --force ${TEST_CONTAINER}`))).toBe(true);
  expect(existsSync(m.release("example", NEW))).toBe(false);
});
