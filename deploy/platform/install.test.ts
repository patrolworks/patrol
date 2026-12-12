import { expect, test } from "bun:test";
import { existsSync, readFileSync, readlinkSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { firstInstall, manualRollback, removeModule, rotateModule } from "../install.ts";
import { moduleHost } from "../machine.ts";
import { readEnvFile } from "../postgres.ts";
import type { Answer, FakeManifest } from "../support.ts";
import { fakeMachine, fakePatrolConfig, NEW, OLD } from "../support.ts";

/**
 * A machine whose container appears when the deploy starts it: the shared Postgres has to be provable, by label, before
 * provision, backup or restore may address it.
 */
const answers = () => {
  let created = false;
  return (line: string): { code?: number; out?: string; err?: string } | undefined => {
    if (line.includes("run --detach")) created = true;
    if (/^(container|docker) inspect patrol-postgres/.test(line))
      return created
        ? {
            out: JSON.stringify([
              { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
            ]),
          }
        : { code: 1, err: "not found" };
    if (/^(container|docker) inspect /.test(line)) return { code: 1, err: "not found" };
    return line.includes("rev-parse") ? { out: `${NEW}\n` } : undefined;
  };
};

const machine = (adjust?: Answer, adjustManifest?: (manifest: FakeManifest) => void) => {
  const base = answers();
  return fakeMachine((line) => adjust?.(line) ?? base(line), adjustManifest);
};

test("install without modules creates the base only and shell service", async () => {
  const m = machine();
  rmSync(m.at.config);
  await expect(firstInstall(m.deps, "/usr/bin/bun")).rejects.toThrow("Configure patrol.yaml");
  writeFileSync(m.at.config, fakePatrolConfig());
  await firstInstall(m.deps, "/usr/bin/bun");
  expect(existsSync(m.at.installed("patrol"))).toBe(true);
  expect(readFileSync(m.at.config, "utf8")).toContain("instance");
  expect(existsSync(m.at.installed("tracepatrol"))).toBe(false);
  expect(m.lines().some((line) => line.includes("com.patrol.shell"))).toBe(true);
  expect(readFileSync(join(m.at.configDir, "shell.yaml"), "utf8")).toContain("modules: {}");
  expect(readFileSync(join(m.at.configDir, "shell-secrets.env"), "utf8")).toContain("PATROL_SHELL_DATABASE_URL=");
});

test("one chosen module can be installed and removed without deleting its database credentials", async () => {
  const m = machine();
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);
  const installed = JSON.parse(readFileSync(m.at.installed("tracepatrol"), "utf8"));
  expect(installed.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
  const secret = join(m.at.configDir, "tracepatrol-secrets.env");
  expect(existsSync(secret)).toBe(true);
  await removeModule(m.deps, "tracepatrol");
  expect(existsSync(m.at.installed("tracepatrol"))).toBe(false);
  expect(existsSync(secret)).toBe(true);
  expect(readFileSync(join(m.at.configDir, "shell.yaml"), "utf8")).not.toContain("tracepatrol");
});

test("rollback refuses a missing previous release", async () => {
  const m = machine();
  m.installed("tracepatrol", NEW, OLD);
  await expect(manualRollback(m.deps, "tracepatrol")).rejects.toThrow("Previous release is unavailable");
});

test("purge requires explicit confirmation before any state changes", async () => {
  const m = machine();
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);
  const before = m.lines().length;
  await expect(removeModule(m.deps, "tracepatrol", { purge: true, confirm: false })).rejects.toThrow("confirmation");
  expect(m.lines()).toHaveLength(before);
  expect(existsSync(m.at.installed("tracepatrol"))).toBe(true);
});

test("a selected port collision is refused before provisioning that module", async () => {
  const m = machine();
  m.installed("contextpatrol", OLD);
  const port = 10000 + [..."tracepatrol"].reduce((sum, c) => sum + c.charCodeAt(0), 0);
  writeFileSync(
    m.at.installed("contextpatrol"),
    JSON.stringify({ sha: OLD, previous: null, url: `http://127.0.0.1:${port}` }),
  );
  await expect(firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"])).rejects.toThrow("already used");
  expect(existsSync(join(m.at.configDir, "tracepatrol-secrets.env"))).toBe(false);
});

test("confirmed purge removes only the selected module credentials", async () => {
  let running = false;
  const m = machine((line) =>
    running && /^(container|docker) inspect /.test(line)
      ? {
          out: JSON.stringify([
            { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
          ]),
        }
      : undefined,
  );
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);
  running = true;
  await removeModule(m.deps, "tracepatrol", { purge: true, confirm: true });
  expect(existsSync(join(m.at.configDir, "tracepatrol-secrets.env"))).toBe(false);
  expect(existsSync(join(m.at.configDir, "shell-secrets.env"))).toBe(true);
});

test("failed rollback verification restores the running release and installed record", async () => {
  let failVerify = false;
  const m = machine((line) => (line.includes("bun run verify") && failVerify ? { code: 1 } : undefined));
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);
  const host = moduleHost(m.deps, "tracepatrol");
  await host.prepare(OLD);
  await host.install(OLD);
  host.record(OLD);
  failVerify = true;
  await expect(manualRollback(m.deps, "tracepatrol")).rejects.toThrow();
  expect(readlinkSync(m.at.current("tracepatrol"))).toBe(m.release("tracepatrol", OLD));
  expect(JSON.parse(readFileSync(m.at.installed("tracepatrol"), "utf8")).sha).toBe(OLD);
});

test("installing a module later regenerates shell config and restarts the shell", async () => {
  const m = machine();
  await firstInstall(m.deps, "/usr/bin/bun");
  const before = m.lines().length;
  await firstInstall(m.deps, "/usr/bin/bun", ["contextpatrol"]);
  const config = readFileSync(join(m.at.configDir, "shell.yaml"), "utf8");
  expect(config).toContain("contextpatrol:");
  expect(config).not.toContain("PASSWORD");
  expect(
    m
      .lines()
      .slice(before)
      .some((line) => line.includes("kickstart -k") && line.includes("com.patrol.shell")),
  ).toBe(true);
});

test("a failed first module verification stops its service and leaves no installed marker", async () => {
  const m = machine((line) => (line.includes("bun run verify") ? { code: 1, err: "failed" } : undefined));
  await expect(firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"])).rejects.toThrow("verify failed");
  expect(existsSync(m.at.installed("tracepatrol"))).toBe(false);
  expect(existsSync(m.at.current("tracepatrol"))).toBe(false);
  expect(m.lines().some((line) => line.includes("bootout") && line.includes("tracepatrol"))).toBe(true);
});

test("a backend cannot reuse the shell's configured port", async () => {
  const m = machine();
  await firstInstall(m.deps, "/usr/bin/bun");
  const port = 10000 + [..."tracepatrol"].reduce((sum, c) => sum + c.charCodeAt(0), 0);
  writeFileSync(m.at.config, fakePatrolConfig(`shell:\n  port: ${port}\n`));
  await expect(firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"])).rejects.toThrow("already used");
});

test("installing a module provisions its own database and touches no other", async () => {
  const m = machine();
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);
  const own = readFileSync(join(m.at.configDir, "tracepatrol-secrets.env"), "utf8");
  expect(own).toMatch(/^PATROL_TRACEPATROL_DATABASE_URL=postgres:\/\/tracepatrol:/m);
  const shell = readFileSync(join(m.at.configDir, "shell-secrets.env"), "utf8");
  expect(shell).not.toContain("tracepatrol");
  expect(existsSync(join(m.at.configDir, "contextpatrol-secrets.env"))).toBe(false);
});

test("removing a module keeps its database, credentials and data untouched", async () => {
  const m = machine();
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);
  const before = m.lines().length;
  await removeModule(m.deps, "tracepatrol");
  const after = m.lines().slice(before);
  // Nothing reaches the database: no statement, no drop, no restore.
  expect(after.some((line) => line.includes("psql"))).toBe(false);
  expect(existsSync(join(m.at.configDir, "tracepatrol-secrets.env"))).toBe(true);
  expect(existsSync(join(m.at.configDir, "shell-secrets.env"))).toBe(true);
  // The shell restarts with the configuration that no longer names the module.
  expect(after.some((line) => line.includes("kickstart -k") && line.includes("com.patrol.shell"))).toBe(true);
  expect(readFileSync(join(m.at.configDir, "shell.yaml"), "utf8")).not.toContain("tracepatrol");
});

test("a purge is the only path that reaches the module database", async () => {
  let running = false;
  const m = machine((line) =>
    running && /^(container|docker) inspect /.test(line)
      ? {
          out: JSON.stringify([
            { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
          ]),
        }
      : undefined,
  );
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);
  running = true;
  const before = m.lines().length;
  await removeModule(m.deps, "tracepatrol", { purge: true, confirm: true });
  const after = m.lines().slice(before);
  expect(after.some((line) => line.includes("psql"))).toBe(true);
  expect(existsSync(join(m.at.configDir, "tracepatrol-secrets.env"))).toBe(false);
});

test("a backend cannot take the port the installation gives to postgres", async () => {
  const m = machine(undefined, (manifest) => {
    manifest.listen.port = 5432;
  });
  await expect(firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"])).rejects.toThrow("already used by the base");
  expect(existsSync(m.at.installed("tracepatrol"))).toBe(false);
});

test("the base is not a choice and an unknown name installs nothing", async () => {
  const m = machine();
  await expect(firstInstall(m.deps, "/usr/bin/bun", ["patrol"])).rejects.toThrow("Unknown optional module");
  await expect(firstInstall(m.deps, "/usr/bin/bun", ["example"])).rejects.toThrow("Unknown optional module");
  expect(existsSync(m.at.installed("example"))).toBe(false);
});

test("removing something that is not an installed module is refused", async () => {
  const m = machine();
  await firstInstall(m.deps, "/usr/bin/bun");
  await expect(removeModule(m.deps, "patrol")).rejects.toThrow("Only an installed optional module");
  await expect(removeModule(m.deps, "tracepatrol")).rejects.toThrow("is not installed");
  expect(existsSync(m.at.installed("patrol"))).toBe(true);
});

test("installing patrol builds apps/shell before pointing current and installing the shell service", async () => {
  const m = machine();
  await firstInstall(m.deps, "/usr/bin/bun");
  const lines = m.lines();
  const buildIndex = lines.findIndex(
    (line) => line.startsWith("bun run --cwd apps/shell build") && line.includes(`/releases/patrol/${NEW})`),
  );
  const bootstrapIndex = lines.findIndex(
    (line) => line.includes("launchctl bootstrap") && line.includes("com.patrol.shell"),
  );
  expect(buildIndex).toBeGreaterThan(-1);
  expect(bootstrapIndex).toBeGreaterThan(buildIndex);
});

test("a failed shell build aborts installing patrol before pointing current or starting the shell", async () => {
  const m = machine((line) =>
    line.startsWith("bun run --cwd apps/shell build") ? { code: 1, err: "vite failed" } : undefined,
  );
  await expect(firstInstall(m.deps, "/usr/bin/bun")).rejects.toThrow("vite failed");
  expect(existsSync(m.at.current("patrol"))).toBe(false);
  expect(existsSync(m.at.installed("patrol"))).toBe(false);
  expect(m.lines().some((line) => line.includes("com.patrol.shell"))).toBe(false);
});

test("rolling back patrol restores the previous release, restarts the shell, and leaves postgres untouched", async () => {
  const m = machine();
  await firstInstall(m.deps, "/usr/bin/bun");
  const host = moduleHost(m.deps, "patrol");
  await host.prepare(OLD);
  await host.install(OLD);
  host.record(OLD);
  const before = m.lines().length;
  expect(await manualRollback(m.deps, "patrol")).toBe(NEW);
  const after = m.lines().slice(before);
  expect(readlinkSync(m.at.current("patrol"))).toBe(m.release("patrol", NEW));
  expect(JSON.parse(readFileSync(m.at.installed("patrol"), "utf8"))).toEqual({ sha: NEW, previous: null });
  expect(after.some((line) => line.includes("kickstart -k") && line.includes("com.patrol.shell"))).toBe(true);
  expect(after.some((line) => line.includes("psql"))).toBe(false);
});

test("a failed shell restart during patrol rollback restores the previous current symlink", async () => {
  let failRestart = false;
  const m = machine((line) => (failRestart && line.includes("kickstart -k") ? { code: 1 } : undefined));
  await firstInstall(m.deps, "/usr/bin/bun");
  const host = moduleHost(m.deps, "patrol");
  await host.prepare(OLD);
  await host.install(OLD);
  host.record(OLD);
  failRestart = true;
  await expect(manualRollback(m.deps, "patrol")).rejects.toThrow("Service manager command failed");
  expect(readlinkSync(m.at.current("patrol"))).toBe(m.release("patrol", OLD));
  expect(JSON.parse(readFileSync(m.at.installed("patrol"), "utf8"))).toEqual({ sha: OLD, previous: NEW });
});

test("firstInstall pairs credentials before lifecycle.install and unpairs on remove", async () => {
  const m = machine();
  const logs: string[] = [];
  m.deps.log = (line) => logs.push(line);
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);

  const modSecrets = readEnvFile(join(m.at.configDir, "tracepatrol-secrets.env"));
  const shellSecrets = readEnvFile(join(m.at.configDir, "shell-secrets.env"));
  const readToken = modSecrets.get("PATROL_TRACEPATROL_TOKEN") ?? "";
  const opToken = modSecrets.get("PATROL_TRACEPATROL_OPERATOR_TOKEN") ?? "";
  expect(readToken).toMatch(/^[0-9a-f]{64}$/);
  expect(opToken).toMatch(/^[0-9a-f]{64}$/);
  expect(shellSecrets.get("PATROL_SHELL_TRACEPATROL_READ_TOKEN")).toBe(readToken);
  expect(shellSecrets.get("PATROL_SHELL_TRACEPATROL_OPERATOR_TOKEN")).toBe(opToken);
  expect(statSync(join(m.at.configDir, "shell-secrets.env")).mode & 0o777).toBe(0o600);
  expect(m.lines().join("\n")).not.toContain(readToken);
  expect(logs.join("\n")).not.toContain(readToken);

  await removeModule(m.deps, "tracepatrol");
  const afterRemove = readEnvFile(join(m.at.configDir, "shell-secrets.env"));
  expect(afterRemove.has("PATROL_SHELL_TRACEPATROL_READ_TOKEN")).toBe(false);
  expect(afterRemove.has("PATROL_SHELL_TRACEPATROL_OPERATOR_TOKEN")).toBe(false);
  expect(afterRemove.has("PATROL_SHELL_DATABASE_URL")).toBe(true);
});

test("confirmed purge runs lifecycle.purge before DB drop and preserves DB/secrets if purge fails", async () => {
  let running = false;
  let failPurge = false;
  const m = machine((line) => {
    if (line.includes("bun run purge") && failPurge) return { code: 1, err: "purge boom" };
    if (running && /^(container|docker) inspect /.test(line)) {
      return {
        out: JSON.stringify([
          { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
        ]),
      };
    }
    return undefined;
  });
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);
  running = true;

  failPurge = true;
  const beforeFail = m.lines().length;
  await expect(removeModule(m.deps, "tracepatrol", { purge: true, confirm: true })).rejects.toThrow("purge");
  const failedLines = m.lines().slice(beforeFail);
  expect(failedLines.some((line) => line.includes("psql"))).toBe(false);
  expect(existsSync(join(m.at.configDir, "tracepatrol-secrets.env"))).toBe(true);
  expect(existsSync(m.at.installed("tracepatrol"))).toBe(true);
  expect(readEnvFile(join(m.at.configDir, "shell-secrets.env")).has("PATROL_SHELL_TRACEPATROL_READ_TOKEN")).toBe(true);

  failPurge = false;
  const beforeSuccess = m.lines().length;
  await removeModule(m.deps, "tracepatrol", { purge: true, confirm: true });
  const okLines = m.lines().slice(beforeSuccess);
  const purgeIdx = okLines.findIndex((line) => line.includes("bun run purge"));
  const dbIdx = okLines.findIndex((line) => line.includes("psql"));
  expect(purgeIdx).toBeGreaterThan(-1);
  expect(dbIdx).toBeGreaterThan(purgeIdx);
  expect(readEnvFile(join(m.at.configDir, "shell-secrets.env")).has("PATROL_SHELL_TRACEPATROL_READ_TOKEN")).toBe(false);
});

test("rotateModule replaces tokens on both sides, upgrades the module, restarts the shell, and never logs secrets", async () => {
  const m = machine();
  const logs: string[] = [];
  m.deps.log = (line) => logs.push(line);
  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);

  const beforeMod = readEnvFile(join(m.at.configDir, "tracepatrol-secrets.env"));
  const beforeShell = readEnvFile(join(m.at.configDir, "shell-secrets.env"));
  const oldRead = beforeMod.get("PATROL_TRACEPATROL_TOKEN") ?? "";
  const oldOp = beforeMod.get("PATROL_TRACEPATROL_OPERATOR_TOKEN") ?? "";
  const dbUrl = beforeMod.get("PATROL_TRACEPATROL_DATABASE_URL") ?? "";
  const shellDbUrl = beforeShell.get("PATROL_SHELL_DATABASE_URL") ?? "";

  const start = m.lines().length;
  expect(await rotateModule(m.deps, "tracepatrol")).toBe(2);
  const runLines = m.lines().slice(start);

  const afterMod = readEnvFile(join(m.at.configDir, "tracepatrol-secrets.env"));
  const afterShell = readEnvFile(join(m.at.configDir, "shell-secrets.env"));
  const newRead = afterMod.get("PATROL_TRACEPATROL_TOKEN") ?? "";
  const newOp = afterMod.get("PATROL_TRACEPATROL_OPERATOR_TOKEN") ?? "";

  expect(newRead).toMatch(/^[0-9a-f]{64}$/);
  expect(newOp).toMatch(/^[0-9a-f]{64}$/);
  expect(newRead).not.toBe(oldRead);
  expect(newOp).not.toBe(oldOp);
  expect(afterShell.get("PATROL_SHELL_TRACEPATROL_READ_TOKEN")).toBe(newRead);
  expect(afterShell.get("PATROL_SHELL_TRACEPATROL_OPERATOR_TOKEN")).toBe(newOp);
  expect(afterMod.get("PATROL_TRACEPATROL_DATABASE_URL")).toBe(dbUrl);
  expect(afterShell.get("PATROL_SHELL_DATABASE_URL")).toBe(shellDbUrl);

  expect(runLines.some((line) => line.includes("bun run upgrade"))).toBe(true);
  expect(runLines.some((line) => line.includes("bun run verify"))).toBe(true);
  expect(runLines.some((line) => line.includes("kickstart -k") && line.includes("com.patrol.shell"))).toBe(true);
  const allOutput = `${m.lines().join("\n")}\n${logs.join("\n")}`;
  expect(allOutput).not.toContain(oldRead);
  expect(allOutput).not.toContain(newRead);
  expect(allOutput).not.toContain(oldOp);
  expect(allOutput).not.toContain(newOp);

  await expect(rotateModule(m.deps, "patrol")).rejects.toThrow("optional module");
  await expect(rotateModule(m.deps, "contextpatrol")).rejects.toThrow("not installed");
});

test("firstInstall preserves existing patrol.yaml with postgres.port, checks collision against it, and fails early if occupied", async () => {
  const m = machine();
  const customConfig = fakePatrolConfig("state_dir: ~/.patrol/custom\npostgres:\n  port: 5433\n");
  writeFileSync(m.at.config, customConfig, { mode: 0o600 });

  await firstInstall(m.deps, "/usr/bin/bun", ["tracepatrol"]);
  expect(readFileSync(m.at.config, "utf8")).toBe(customConfig);
  const run = m.lines().find((line) => line.includes("patrol-postgres") && line.includes("run --detach"));
  expect(run).toContain("--publish 127.0.0.1:5433:5432");
  expect(readFileSync(join(m.at.configDir, "shell-secrets.env"), "utf8")).toContain("@127.0.0.1:5433/patrol");
  expect(readFileSync(join(m.at.configDir, "tracepatrol-secrets.env"), "utf8")).toContain(
    "@127.0.0.1:5433/tracepatrol",
  );

  // Module on port 5432 is allowed when postgres.port is 5433, while 5433 is refused.
  const freeModule5432 = machine(undefined, (manifest) => {
    manifest.listen.port = 5432;
  });
  writeFileSync(freeModule5432.at.config, customConfig, { mode: 0o600 });
  await firstInstall(freeModule5432.deps, "/usr/bin/bun", ["tracepatrol"]);
  expect(existsSync(freeModule5432.at.installed("tracepatrol"))).toBe(true);

  const collidingModule = machine(undefined, (manifest) => {
    manifest.listen.port = 5433;
  });
  writeFileSync(collidingModule.at.config, customConfig, { mode: 0o600 });
  await expect(firstInstall(collidingModule.deps, "/usr/bin/bun", ["tracepatrol"])).rejects.toThrow(
    "already used by the base",
  );

  // Occupied host port aborts before running containers or installing units.
  const occupied = machine();
  occupied.deps.portInUse = async () => true;
  await expect(firstInstall(occupied.deps, "/usr/bin/bun", [])).rejects.toThrow("127.0.0.1:5432");
  expect(occupied.lines().some((line) => line.includes("run --detach"))).toBe(false);
  expect(existsSync(occupied.at.installed("patrol"))).toBe(false);

  // Invalid postgres config fails early before touching containers.
  const invalid = machine();
  writeFileSync(invalid.at.config, fakePatrolConfig("postgres:\n  unknown: 1\n"));
  await expect(firstInstall(invalid.deps, "/usr/bin/bun", [])).rejects.toThrow("postgres.unknown: unknown key");
  expect(invalid.lines()).toEqual([]);
});

test("install uses pinned revisions and rejects a missing pin before executing commands", async () => {
  const missing = machine();
  missing.deps.installHead = false;
  // The registry of an empty release, whatever this tree's own pins are: the missing-pin path does not depend on them.
  missing.deps.releaseRegistry = { release: { modules: {} } };
  await expect(firstInstall(missing.deps, "/usr/bin/bun")).rejects.toThrow("release.modules.patrol.sha");
  expect(missing.lines()).toEqual([]);

  const pinned = machine();
  pinned.deps.installHead = false;
  pinned.deps.releaseRegistry = { release: { modules: { patrol: { sha: OLD } } } };
  await firstInstall(pinned.deps, "/usr/bin/bun");
  expect(JSON.parse(readFileSync(pinned.at.installed("patrol"), "utf8")).sha).toBe(OLD);
  expect(pinned.lines().some((line) => line.includes(`fetch origin ${OLD}`))).toBe(true);
  expect(pinned.lines().some((line) => line.includes("rev-parse refs/heads/main"))).toBe(false);
});
