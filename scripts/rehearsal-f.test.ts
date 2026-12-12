import { fakePatrolConfig } from "../deploy/support.ts";
/**
 * Rehearses the Step F clean macOS installation flow in a throwaway HOME:
 * base Postgres + shell install, incremental install of every optional module in
 * `modules.json` with automatic credential pairing, upgrade, status with runtime +
 * health readiness, credential rotation, rollback, isolated purge and reinstall, plus
 * real shell user CLI and HTTP auth/proxy/modules verification against PG17.
 */

import { afterAll, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { startFromFiles } from "../apps/shell/src/main.ts";
import { loadShellConfig } from "../apps/shell/src/server/config.ts";
import { testDatabase } from "../contract/database/testing.ts";
import type { ModuleCredential } from "../contract/module/manifest.ts";
import { moduleSecretKey, shellSecretsPath, shellTokenKey } from "../deploy/credentials.ts";
import { testDatabase as deployTestDatabase } from "../deploy/db.ts";
import { deployModule } from "../deploy/deploy.ts";
import { firstInstall, manualRollback, removeModule, rotateModule } from "../deploy/install.ts";
import { layout } from "../deploy/layout.ts";
import { type Exec, type MachineDeps, moduleHost, readInstalled } from "../deploy/machine.ts";
import { MODULES } from "../deploy/plan.ts";
import { launchdView } from "../deploy/platform/fake-launchd.ts";
import { serviceManager, serviceRef } from "../deploy/platform/host.ts";
import { readEnvFile } from "../deploy/postgres.ts";
import { status } from "../deploy/status.ts";

const home = realpathSync(mkdtempSync(join(tmpdir(), "patrol-f-rp-rehearsal-")));
afterAll(() => rmSync(home, { recursive: true, force: true }));

const origin = (id: string) => join(home, "origin", id);
const optionalModules = MODULES.filter((id) => id !== "patrol");

const MODULE_CREDENTIALS: Record<string, { secrets: string[]; credentials: ModuleCredential[] }> = {
  omnipatrol: {
    secrets: ["DATABASE_URL", "READ_TOKEN", "OPERATOR_TOKEN"],
    credentials: [
      { secret: "READ_TOKEN", role: "read" },
      { secret: "OPERATOR_TOKEN", role: "operator" },
    ],
  },
  tracepatrol: {
    secrets: ["DATABASE_URL", "SHELL_TOKEN"],
    credentials: [{ secret: "SHELL_TOKEN", role: "read" }],
  },
  contextpatrol: {
    secrets: ["DATABASE_URL", "TOKEN"],
    credentials: [{ secret: "TOKEN", role: "read" }],
  },
};

function git(id: string, ...args: string[]): string {
  const result = Bun.spawnSync([
    "git",
    "-C",
    origin(id),
    "-c",
    "user.name=Test",
    "-c",
    "user.email=test@example.com",
    ...args,
  ]);
  if (result.exitCode !== 0) throw new Error(result.stderr.toString());
  return result.stdout.toString().trim();
}

function commit(id: string, file: string, content: string): string {
  writeFileSync(join(origin(id), file), content);
  git(id, "add", ".");
  git(id, "commit", "-qm", `update ${id}`);
  return git(id, "rev-parse", "HEAD");
}

function createHarness() {
  const root = realpathSync(mkdtempSync(join(home, "run-")));
  const at = layout(root);
  mkdirSync(at.configDir, { recursive: true });
  writeFileSync(at.config, fakePatrolConfig());
  const calls: string[] = [];
  const runningContainers = new Set<string>();
  const containerLabels = new Map<string, Record<string, string>>();
  const resources = new Map<string, { name: string; labels: Record<string, string> }>();
  const databases = new Set<string>(["postgres"]);
  const roles = new Set<string>(["postgres"]);

  const launchd = launchdView();
  const exec: Exec = async (argv, options) => {
    const line = argv.join(" ").replaceAll(root, "~");
    calls.push(line);
    const known = launchd(argv);
    if (known) return known;

    if (argv[0] === "git") {
      const mapped = argv.map((arg) =>
        arg.replace(/^https:\/\/github\.com\/patrolworks\/([a-z-]+)\.git$/, (_, id: string) => origin(id)),
      );
      if (mapped.some((arg) => arg.startsWith("https://"))) throw new Error("Network is forbidden in Step F rehearsal");
      const result = Bun.spawnSync(mapped, { cwd: options?.cwd ?? root });
      return { code: result.exitCode, out: result.stdout.toString(), err: result.stderr.toString() };
    }

    if (argv[0] === "container" || argv[0] === "docker") {
      const verb = argv[1] ?? "";
      if ((verb === "network" || verb === "volume") && argv[2] === "inspect") {
        const resource = resources.get(`${verb}:${argv[3]}`);
        return resource
          ? { code: 0, out: JSON.stringify([resource]), err: "" }
          : { code: 1, out: "", err: "not found" };
      }
      if ((verb === "network" || verb === "volume") && argv[2] === "create") {
        const name = argv.at(-1) ?? "";
        const labels: Record<string, string> = {};
        for (let i = 3; i < argv.length - 1; i++)
          if (argv[i] === "--label") {
            const [key, value] = (argv[++i] ?? "").split("=", 2);
            if (key && value) labels[key] = value;
          }
        resources.set(`${verb}:${name}`, { name, labels });
      }
      if (verb === "inspect") {
        const name = argv[2] ?? "";
        if (!runningContainers.has(name)) return { code: 1, out: "", err: "not found" };
        // The label the container was run with: the engine answers what was stamped at creation, nothing invented.
        const stamped = containerLabels.get(name)?.["patrol.prefix"];
        const prefix = stamped ?? (name === "patrol-db-test" ? deployTestDatabase(layout(home)).owner : "patrol");
        return {
          code: 0,
          out: JSON.stringify([
            {
              name,
              configuration: { labels: { "patrol.prefix": prefix } },
              status: { state: "running" },
            },
          ]),
          err: "",
        };
      }
      if (verb === "run") {
        const nameIdx = argv.indexOf("--name");
        const name = nameIdx >= 0 ? (argv[nameIdx + 1] ?? "") : "";
        if (name) {
          runningContainers.add(name);
          const runLabels: Record<string, string> = {};
          for (let i = 0; i + 1 < argv.length; i++) {
            if (argv[i] !== "--label") continue;
            const [key, value] = (argv[++i] ?? "").split("=", 2);
            if (key && value) runLabels[key] = value;
          }
          containerLabels.set(name, runLabels);
        }
      }
      if (verb === "start" && argv[2]) runningContainers.add(argv[2]);
      if ((verb === "stop" || verb === "delete" || verb === "rm") && argv[2]) {
        runningContainers.delete(argv[2]);
        containerLabels.delete(argv[2]);
      }
      if (verb === "exec") {
        if (argv.includes("pg_isready")) {
          const name = argv[2] ?? "";
          return { code: runningContainers.has(name) ? 0 : 1, out: "", err: "" };
        }
        if (argv.includes("pg_dump")) {
          const fileIdx = argv.indexOf("--file");
          const target = fileIdx >= 0 ? argv[fileIdx + 1] : undefined;
          if (target) {
            mkdirSync(at.backups, { recursive: true });
            writeFileSync(join(at.backups, basename(target)), "dump-bytes");
          }
          return { code: 0, out: "", err: "" };
        }
        if (argv.includes("psql")) {
          const fileIdx = argv.indexOf("--file");
          const containerPath = fileIdx >= 0 ? argv[fileIdx + 1] : undefined;
          const statement = containerPath ? readFileSync(join(at.backups, basename(containerPath)), "utf8").trim() : "";
          const roleQuery = /^select 1 from pg_roles where rolname = '([^']+)'/.exec(statement);
          if (roleQuery?.[1]) return { code: 0, out: roles.has(roleQuery[1]) ? "1\n" : "", err: "" };
          const dbQuery = /^select 1 from pg_database where datname = '([^']+)'/.exec(statement);
          if (dbQuery?.[1]) return { code: 0, out: databases.has(dbQuery[1]) ? "1\n" : "", err: "" };
          const createRole = /^create role "?([^"\s]+)"?/i.exec(statement);
          if (createRole?.[1]) roles.add(createRole[1]);
          const createDb = /^create database "?([^"\s]+)"?/i.exec(statement);
          if (createDb?.[1]) databases.add(createDb[1]);
          const dropDb = /^drop database if exists "?([^"\s]+)"?/i.exec(statement);
          if (dropDb?.[1]) databases.delete(dropDb[1]);
          const dropRole = /^drop role if exists "?([^"\s]+)"?/i.exec(statement);
          if (dropRole?.[1]) roles.delete(dropRole[1]);
          return { code: 0, out: "", err: "" };
        }
      }
      return { code: 0, out: "", err: "" };
    }

    return { code: 0, out: "", err: "" };
  };

  const deps: MachineDeps = {
    layout: at,
    installHead: true,
    exec,
    gitEnv: async () => ({}),
    matrix: () => null,
    gate: async () => null,
    portInUse: async () => false,
    uid: 501,
    platform: "darwin",
  };

  return { root, at, deps, calls, databases, roles };
}

function seedOrigins(ports: Record<string, number> = {}) {
  const initialShas = new Map<string, string>();
  // The integration fields of the example are not under test here.
  const {
    offers: _offers,
    uses: _uses,
    external: _external,
    ...example
  } = JSON.parse(readFileSync(join(import.meta.dir, "..", "contract/module/example.json"), "utf8"));

  if (!existsSync(origin("patrol"))) {
    mkdirSync(origin("patrol"), { recursive: true });
    git("patrol", "init", "-qb", "main");
  }
  const baseSha = commit("patrol", "README.md", `base-${Date.now()}\n`);
  initialShas.set("patrol", baseSha);

  optionalModules.forEach((id, index) => {
    if (!existsSync(origin(id))) {
      mkdirSync(origin(id), { recursive: true });
      git(id, "init", "-qb", "main");
    }
    const spec = MODULE_CREDENTIALS[id] ?? {
      secrets: ["DATABASE_URL", "TOKEN"],
      credentials: [{ secret: "TOKEN", role: "read" }],
    };
    const manifest = {
      ...example,
      id,
      title: id,
      listen: { port: ports[id] ?? 13201 + index },
      secrets: spec.secrets,
      credentials: spec.credentials,
      config: `${id}.yaml`,
    };
    writeFileSync(join(origin(id), "patrol.module.json"), JSON.stringify(manifest, null, 2));
    initialShas.set(id, commit(id, "README.md", `${id} ${ports[id] ?? index}\n`));
  });

  return initialShas;
}

function freePort(): number {
  const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response() });
  const port = server.port;
  server.stop(true);
  if (!port) throw new Error("Unable to reserve a local test port");
  return port;
}

test("Step F macOS install sequence covers base, paired modules, rotate, rollback, purge, and reinstall", async () => {
  const initialShas = seedOrigins();
  const h = createHarness();
  const manager = serviceManager(h.deps);

  // 1. Base install: shared Postgres + shell (`patrol`).
  await firstInstall(h.deps, "/usr/bin/bun", []);
  expect(h.databases.has("patrol")).toBe(true);
  expect(h.roles.has("patrol")).toBe(true);
  expect(statSync(join(h.at.configDir, "shell-secrets.env")).mode & 0o777).toBe(0o600);
  expect(readEnvFile(join(h.at.configDir, "shell-secrets.env")).get("PATROL_SHELL_DATABASE_URL")).toContain("/patrol");

  const shellConfigPath = join(h.at.configDir, "shell.yaml");
  expect(statSync(shellConfigPath).mode & 0o777).toBe(0o600);
  expect(loadShellConfig(shellConfigPath).modules).toEqual({});
  expect(manager.installed(serviceRef("shell"))).toBe(true);
  expect(manager.installed(serviceRef("deploy"))).toBe(true);
  expect(manager.installed(serviceRef("boot"))).toBe(true);
  expect(h.calls.some((line) => line.startsWith("bun run --cwd apps/shell build"))).toBe(true);

  const baseStatus = await status(h.deps);
  expect(baseStatus).toEqual(["postgres: running (127.0.0.1:5432)", `shell: ${initialShas.get("patrol")} (stopped)`]);

  // 2. Install every optional module incrementally; deploy pairs credentials automatically.
  for (const id of optionalModules) {
    const beforeCalls = h.calls.length;
    await firstInstall(h.deps, "/usr/bin/bun", [id]);
    const stepCalls = h.calls.slice(beforeCalls);
    expect(h.databases.has(id)).toBe(true);
    expect(readInstalled(h.at.installed(id))?.sha).toBe(initialShas.get(id));
    expect(stepCalls.some((line) => line.includes("kickstart -k") && line.includes("com.patrol.shell"))).toBe(true);
  }

  const shellEnvAfterInstall = readEnvFile(shellSecretsPath(h.at));
  for (const id of optionalModules) {
    const modEnv = readEnvFile(join(h.at.configDir, `${id}-secrets.env`));
    for (const decl of MODULE_CREDENTIALS[id]?.credentials ?? []) {
      const value = modEnv.get(moduleSecretKey(id, decl.secret)) ?? "";
      expect(value).toMatch(/^[0-9a-f]{64}$/);
      expect(shellEnvAfterInstall.get(shellTokenKey(id, decl.role))).toBe(value);
      expect(h.calls.join("\n")).not.toContain(value);
    }
  }

  const fullShellConfig = loadShellConfig(shellConfigPath);
  expect(Object.keys(fullShellConfig.modules).sort()).toEqual([...optionalModules].sort());

  // 3. Rotate credentials for one optional module.
  const targetOptional = optionalModules[0];
  if (!targetOptional) throw new Error("Expected at least one optional module");
  const targetDecl = MODULE_CREDENTIALS[targetOptional]?.credentials[0];
  if (!targetDecl) throw new Error("Expected credential declaration");
  const preRotate = readEnvFile(shellSecretsPath(h.at)).get(shellTokenKey(targetOptional, targetDecl.role)) ?? "";
  expect(await rotateModule(h.deps, targetOptional)).toBeGreaterThan(0);
  const postRotate = readEnvFile(shellSecretsPath(h.at)).get(shellTokenKey(targetOptional, targetDecl.role)) ?? "";
  expect(postRotate).toMatch(/^[0-9a-f]{64}$/);
  expect(postRotate).not.toBe(preRotate);
  expect(
    readEnvFile(join(h.at.configDir, `${targetOptional}-secrets.env`)).get(
      moduleSecretKey(targetOptional, targetDecl.secret),
    ),
  ).toBe(postRotate);

  // 4. Upgrade patrol + target module, verify `previous` in status, and roll back both.
  const nextPatrolSha = commit("patrol", "README.md", "base v2\n");
  const nextModuleSha = commit(targetOptional, "README.md", `${targetOptional} v2\n`);
  expect((await deployModule(moduleHost(h.deps, "patrol"), { sha: nextPatrolSha, confirm: true })).code).toBe(0);
  expect((await deployModule(moduleHost(h.deps, targetOptional), { sha: nextModuleSha, confirm: true })).code).toBe(0);

  const upgradedStatus = await status(h.deps);
  expect(upgradedStatus).toContain(`shell: ${nextPatrolSha} (stopped, previous: ${initialShas.get("patrol")})`);
  expect(upgradedStatus).toContain(
    `${targetOptional}: ${nextModuleSha} (stopped, previous: ${initialShas.get(targetOptional)})`,
  );

  const preRollbackCallCount = h.calls.length;
  const patrolInitial = initialShas.get("patrol") ?? "";
  expect(await manualRollback(h.deps, "patrol")).toBe(patrolInitial);
  const patrolRollbackCalls = h.calls.slice(preRollbackCallCount);
  expect(patrolRollbackCalls.some((line) => line.includes("psql"))).toBe(false);
  expect(patrolRollbackCalls.some((line) => line.includes("kickstart -k") && line.includes("com.patrol.shell"))).toBe(
    true,
  );
  expect(basename(readlinkSync(h.at.current("patrol")))).toBe(patrolInitial);

  const moduleInitial = initialShas.get(targetOptional) ?? "";
  expect(await manualRollback(h.deps, targetOptional)).toBe(moduleInitial);
  expect(basename(readlinkSync(h.at.current(targetOptional)))).toBe(moduleInitial);
  expect((await status(h.deps)).some((line) => line.includes("previous:"))).toBe(false);

  // 5. Isolated remove --purge --confirm runs lifecycle.purge, purges DB, unpairs shell token, and allows clean reinstall.
  const beforePurge = h.calls.length;
  await removeModule(h.deps, targetOptional, { purge: true, confirm: true });
  const purgeCalls = h.calls.slice(beforePurge);
  const lifecyclePurgeIdx = purgeCalls.findIndex((line) => line.includes("bun run purge"));
  const psqlIdx = purgeCalls.findIndex((line) => line.includes("psql"));
  expect(lifecyclePurgeIdx).toBeGreaterThan(-1);
  expect(psqlIdx).toBeGreaterThan(lifecyclePurgeIdx);
  expect(existsSync(h.at.installed(targetOptional))).toBe(false);
  expect(existsSync(join(h.at.configDir, `${targetOptional}-secrets.env`))).toBe(false);
  expect(h.databases.has(targetOptional)).toBe(false);
  expect(readEnvFile(shellSecretsPath(h.at)).has(shellTokenKey(targetOptional, targetDecl.role))).toBe(false);
  expect(readEnvFile(shellSecretsPath(h.at)).has("PATROL_SHELL_DATABASE_URL")).toBe(true);
  for (const other of optionalModules.filter((id) => id !== targetOptional)) {
    expect(existsSync(h.at.installed(other))).toBe(true);
    expect(h.databases.has(other)).toBe(true);
  }
  expect(Object.keys(loadShellConfig(shellConfigPath).modules)).not.toContain(targetOptional);

  await firstInstall(h.deps, "/usr/bin/bun", [targetOptional]);
  expect(existsSync(h.at.installed(targetOptional))).toBe(true);
  expect(h.databases.has(targetOptional)).toBe(true);
  expect(readEnvFile(shellSecretsPath(h.at)).get(shellTokenKey(targetOptional, targetDecl.role))).toMatch(
    /^[0-9a-f]{64}$/,
  );
  expect(Object.keys(loadShellConfig(shellConfigPath).modules).sort()).toEqual([...optionalModules].sort());
  // Every install and every prepared release waits for a database, and readiness is two probes half a second apart.
}, 180000);

test("Step F post-install achieves healthy /api/modules across all modules without manual token setup", async () => {
  const h = createHarness();
  const backends: Record<string, ReturnType<typeof Bun.serve>> = {};
  const expectedTokens = new Map<string, string>();
  const ports: Record<string, number> = {};

  for (const id of optionalModules) {
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (request) => {
        const pathname = new URL(request.url).pathname;
        if (pathname === "/health" || pathname === "/health/live") return Response.json({ status: "ok" });
        const expected = expectedTokens.get(id);
        if (expected && request.headers.get("authorization") === `Bearer ${expected}`) {
          return Response.json({ ok: true, id });
        }
        return Response.json({ error: { code: "unauthorized", message: "unauthorized" } }, { status: 401 });
      },
    });
    backends[id] = server;
    if (!server.port) throw new Error(`Expected port for fake ${id}`);
    ports[id] = server.port;
  }

  let app: Awaited<ReturnType<typeof startFromFiles>> | null = null;
  const db = await testDatabase();
  try {
    seedOrigins(ports);
    await firstInstall(h.deps, "/usr/bin/bun", optionalModules);

    const shellSecretsFile = shellSecretsPath(h.at);
    const pairedShell = readEnvFile(shellSecretsFile);
    expect(statSync(shellSecretsFile).mode & 0o777).toBe(0o600);
    // All 4 paired keys land automatically in shell-secrets.env with matching values in each module's secrets file.
    for (const id of optionalModules) {
      const modEnv = readEnvFile(join(h.at.configDir, `${id}-secrets.env`));
      for (const decl of MODULE_CREDENTIALS[id]?.credentials ?? []) {
        const value = modEnv.get(moduleSecretKey(id, decl.secret)) ?? "";
        expect(value).toMatch(/^[0-9a-f]{64}$/);
        expect(pairedShell.get(shellTokenKey(id, decl.role))).toBe(value);
        if (decl.role === "read") expectedTokens.set(id, value);
      }
    }

    // Point only PATROL_SHELL_DATABASE_URL at the real PG17 test database while keeping all auto-paired module tokens.
    pairedShell.set("PATROL_SHELL_DATABASE_URL", db.url);
    writeFileSync(shellSecretsFile, [...pairedShell.entries()].map(([k, v]) => `${k}=${v}\n`).join(""), {
      mode: 0o600,
    });
    chmodSync(shellSecretsFile, 0o600);

    const port = freePort();
    const shellYamlPath = join(h.at.configDir, "shell.yaml");
    writeFileSync(shellYamlPath, readFileSync(shellYamlPath, "utf8").replace(/port:\s*\d+/, `port: ${port}`), {
      mode: 0o600,
    });

    const cliPath = join(import.meta.dir, "..", "apps/shell/src/cli.ts");
    const cliEnv = {
      HOME: h.root,
      PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
      XDG_CONFIG_HOME: join(h.root, ".config"),
      PATROL_HOME: h.at.root,
    };
    const runCli = async (args: string[], stdinText?: string) => {
      const proc = Bun.spawn([process.execPath, cliPath, ...args], {
        env: cliEnv,
        stdin: stdinText === undefined ? "ignore" : new TextEncoder().encode(stdinText),
        stdout: "pipe",
        stderr: "pipe",
      });
      const [out, err, code] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ]);
      return { code, out, err };
    };

    const opPw = `op-${crypto.randomUUID()}`;
    const viewPw = `vw-${crypto.randomUUID()}`;
    expect((await runCli(["user", "add", "operator1", "operator"], `${opPw}\n`)).code).toBe(0);
    expect((await runCli(["user", "add", "viewer1", "viewer"], `${viewPw}\n`)).code).toBe(0);

    app = await startFromFiles({ config: shellYamlPath, secrets: shellSecretsFile, patrolHome: h.at.root });
    const originUrl = `http://127.0.0.1:${port}`;
    const login = await fetch(`${originUrl}/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-patrol-request": "1", origin: originUrl },
      body: JSON.stringify({ username: "operator1", password: opPw }),
    });
    expect(login.status).toBe(204);
    const cookiePair = (login.headers.get("set-cookie") ?? "").split(";")[0] ?? "";

    // No manual token copy happened: all three modules are installed and healthy.
    const modulesResponse = await fetch(`${originUrl}/api/modules`, { headers: { cookie: cookiePair } });
    expect(modulesResponse.status).toBe(200);
    const body = (await modulesResponse.json()) as {
      modules: { id: string; installed: boolean; healthy: boolean; reason?: string }[];
    };
    expect(body.modules).toHaveLength(optionalModules.length);
    for (const item of body.modules) {
      expect(item.installed).toBe(true);
      expect(item.healthy).toBe(true);
      expect(item.reason).toBeUndefined();
    }

    // Paired read credentials reach each backend proxy route without leaking into browser output.
    for (const route of ["/api/patrol/cards", "/api/trace/scopes", "/api/context/repositories"]) {
      const res = await fetch(`${originUrl}${route}`, { headers: { cookie: cookiePair } });
      expect(res.status).toBe(200);
      const text = await res.text();
      for (const secret of expectedTokens.values()) expect(text).not.toContain(secret);
    }

    // Removing one module unpairs only its shell token while leaving the others healthy.
    await removeModule(h.deps, "tracepatrol");
    const afterRemoveEnv = readEnvFile(shellSecretsFile);
    expect(afterRemoveEnv.has("PATROL_SHELL_TRACEPATROL_READ_TOKEN")).toBe(false);
    expect(afterRemoveEnv.has("PATROL_SHELL_OMNIPATROL_READ_TOKEN")).toBe(true);
    expect(afterRemoveEnv.has("PATROL_SHELL_OMNIPATROL_OPERATOR_TOKEN")).toBe(true);
    expect(afterRemoveEnv.has("PATROL_SHELL_CONTEXTPATROL_READ_TOKEN")).toBe(true);
    expect(afterRemoveEnv.get("PATROL_SHELL_DATABASE_URL")).toBe(db.url);

    const afterRemoveModules = (await (
      await fetch(`${originUrl}/api/modules`, { headers: { cookie: cookiePair } })
    ).json()) as { modules: { id: string; installed: boolean; healthy: boolean; reason?: string }[] };
    expect(afterRemoveModules.modules.find((m) => m.id === "tracepatrol")).toMatchObject({
      installed: false,
      healthy: false,
      reason: "not-installed",
    });
    expect(afterRemoveModules.modules.find((m) => m.id === "omnipatrol")?.healthy).toBe(true);
    expect(afterRemoveModules.modules.find((m) => m.id === "contextpatrol")?.healthy).toBe(true);
  } finally {
    if (app) await app.stop();
    await db.drop();
    for (const server of Object.values(backends)) server.stop(true);
  }
  // As above: each installation in the sequence waits for a real readiness, not for a single answer.
}, 180000);
