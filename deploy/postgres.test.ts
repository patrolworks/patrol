import { fakePatrolConfig } from "./support.ts";
/**
 * The shared Postgres, over a fake runtime: the order of the commands, idempotency, and that no password ever becomes an
 * argument or a line of output.
 */

import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ContainerInfo, ContainerRuntime, Result, RunSpec } from "../contract/runtime/index.ts";
import { layout } from "./layout.ts";
import {
  databaseOf,
  IMAGE,
  isPortInUse,
  PORT,
  postgres,
  READY_PROBE,
  SECRETS_FILE,
  SUPERUSER,
  secretsOf,
  urlOf,
  waitUntilReady,
} from "./postgres.ts";

type Call = { argv: readonly string[]; stdin?: string };

/** A runtime that records everything and answers `psql` like a server with nothing in it yet. */
function fakeRuntime(
  options: {
    exists?: boolean;
    answers?: Record<string, string>;
    baseHome?: string;
    /** What a readiness probe answers, before the default "the server is up". */
    probe?: (argv: readonly string[]) => Result | undefined;
  } = {},
) {
  const calls: Call[] = [];
  const specs: RunSpec[] = [];
  const answers = options.answers ?? {};
  const backupsDir = join(options.baseHome ?? home, ".patrol/backups");
  const runtime: ContainerRuntime = {
    kind: "docker",
    cli: "docker",
    async image(reference) {
      calls.push({ argv: ["image", reference] });
    },
    async network(name) {
      calls.push({ argv: ["network", name] });
    },
    async volume(name) {
      calls.push({ argv: ["volume", name] });
    },
    async run(spec) {
      specs.push(spec);
      calls.push({ argv: ["run", spec.name] });
    },
    async exec(name, argv) {
      const at = argv.indexOf("--file");
      const file = at === -1 ? "" : (argv[at + 1] ?? "");
      // The statement is a private file the container reads from the mounted folder.
      const statement =
        file.startsWith("/backups/") && argv.includes("psql")
          ? readFileSync(join(backupsDir, file.slice("/backups/".length)), "utf8")
          : "";
      calls.push({ argv: ["exec", name, ...argv], ...(statement ? { stdin: statement } : {}) });
      const key = argv.includes("pg_dump") ? "pg_dump" : argv.includes("pg_restore") ? "pg_restore" : "psql";
      if (key === "pg_dump") return { code: 0, out: "", err: "" } satisfies Result;
      if (key === "pg_restore") return { code: 0, out: "", err: "" } satisfies Result;
      const answer = Object.entries(answers).find(([needle]) => statement.includes(needle))?.[1] ?? "";
      const probed = options.probe?.(argv);
      if (probed) return probed;
      if (argv.includes("pg_isready")) return { code: 0, out: "", err: "" };
      return { code: 0, out: answer, err: "" } satisfies Result;
    },
    async inspectVolume() {
      return null;
    },
    async inspectNetwork() {
      return null;
    },
    async start(name) {
      calls.push({ argv: ["start", name] });
    },
    async imageRemove() {
      throw new Error("the database component removes no image");
    },
    async volumeRemove() {
      throw new Error("the database component removes no volume");
    },
    async build() {
      throw new Error("the database component builds nothing");
    },
    async logs() {
      return { code: 0, out: "", err: "" } satisfies Result;
    },
    async stop(name) {
      calls.push({ argv: ["stop", name] });
    },
    async inspect(name): Promise<ContainerInfo | null> {
      calls.push({ argv: ["inspect", name] });
      if (!options.exists) return null;
      return { name, running: true, labels: { "patrol.prefix": "patrol" }, address: "10.0.0.2" };
    },
    async remove(name) {
      calls.push({ argv: ["remove", name] });
    },
  };
  return { runtime, calls, specs, argv: (index: number) => calls[index]?.argv.slice(1) ?? [] };
}

const home = mkdtempSync(join(tmpdir(), "patrol-postgres-"));
const at = layout(home);
afterEachCleanup();
function afterEachCleanup() {
  process.on("exit", () => rmSync(home, { recursive: true, force: true }));
}

const free = async () => false;

describe("the shared component", () => {
  test("a first install pulls, creates the volume and runs one container on the loopback", async () => {
    const fake = fakeRuntime();
    await postgres({ runtime: fake.runtime, layout: at, portInUse: free }).install();

    // `argv` drops the engine's own name: inspect, image, the network, the volume, the container, and the readiness
    // probe twice — one answer is what the temporary server of a first initialization gives.
    expect(fake.calls.map((call) => call.argv[0])).toEqual([
      "inspect",
      "image",
      "network",
      "volume",
      "run",
      "exec",
      "exec",
    ]);
    expect(fake.argv(0)).toEqual(["patrol-postgres"]);
    expect(fake.argv(1)).toEqual([IMAGE]);
    expect(fake.argv(2)).toEqual(["patrol"]);
    expect(fake.argv(3)).toEqual(["patrol_postgres"]);
    // Readiness asks the TCP port, which only the server that stays up listens on.
    expect(fake.argv(5)).toEqual(["patrol-postgres", ...READY_PROBE]);
    const [spec] = fake.specs;
    expect(spec?.image).toBe(IMAGE);
    expect(spec?.publish).toEqual([`127.0.0.1:${PORT}:5432`]);
    expect(spec?.labels).toEqual({ "patrol.prefix": "patrol" });
    expect(spec?.mounts?.map((mount) => mount.target)).toEqual(["/var/lib/postgresql/data", "/backups"]);
    // The container's environment comes from a private file, never from an argument.
    const envFile = spec?.envFile ?? "";
    expect(statSync(envFile).mode & 0o777).toBe(0o600);
    // The container's own variable name, because that is what the image reads; the file is the private carrier.
    // The data directory is a subfolder of the volume: the ext4 volume of Apple `container` has a `lost+found` at its
    // root, which `initdb` refuses to initialise over.
    expect(readFileSync(envFile, "utf8")).toMatch(
      /^POSTGRES_PASSWORD=p[0-9a-f]{48}\nPGDATA=\/var\/lib\/postgresql\/data\/pgdata\n$/,
    );
    for (const call of fake.calls) {
      const line = call.argv.join(" ");
      expect(line).not.toContain("--env");
      expect(line).not.toContain("PASSWORD");
    }
  });

  test("a second install keeps the container and the superuser password", async () => {
    const fake = fakeRuntime({ exists: true });
    const component = postgres({ runtime: fake.runtime, layout: at, portInUse: free });
    await component.install();
    expect(fake.calls.filter((call) => call.argv[0] === "run")).toEqual([]);
    const first = readFileSync(join(at.configDir, SECRETS_FILE), "utf8");
    await component.install();
    expect(readFileSync(join(at.configDir, SECRETS_FILE), "utf8")).toBe(first);
  });

  test("a container of another installation is refused and nothing is touched", async () => {
    const fake = fakeRuntime({ exists: true });
    const other = {
      ...fake.runtime,
      inspect: async () => ({
        name: "patrol-postgres",
        running: true,
        labels: { "patrol.prefix": "somebody-else" },
        address: null,
      }),
    };
    await expect(postgres({ runtime: other, layout: at, portInUse: free }).install()).rejects.toThrow(
      "not part of this installation",
    );
    expect(fake.calls.filter((call) => call.argv[0] === "run")).toEqual([]);
  });

  test("uses custom postgres.port from patrol.yaml for publish and URLs while keeping container port 5432", async () => {
    const customHome = mkdtempSync(join(tmpdir(), "patrol-pg-custom-"));
    try {
      const customAt = layout(customHome);
      mkdirSync(customAt.configDir, { recursive: true });
      writeFileSync(customAt.config, fakePatrolConfig("postgres:\n  port: 5433\n"));
      const fake = fakeRuntime({ baseHome: customHome });
      const component = postgres({ runtime: fake.runtime, layout: customAt, portInUse: free });
      expect(component.port).toBe(5433);
      await component.install();
      expect(fake.specs[0]?.publish).toEqual(["127.0.0.1:5433:5432"]);

      await component.provision("patrol");
      await component.provision("omnipatrol");
      expect(readFileSync(secretsOf(customAt, "patrol").path, "utf8")).toContain("@127.0.0.1:5433/patrol");
      expect(readFileSync(secretsOf(customAt, "omnipatrol").path, "utf8")).toContain("@127.0.0.1:5433/omnipatrol");
      expect(urlOf("patrol", "x", "patrol")).toBe("postgres://patrol:x@127.0.0.1:5432/patrol");
      expect(urlOf("patrol", "x", "patrol", 5433)).toBe("postgres://patrol:x@127.0.0.1:5433/patrol");
    } finally {
      rmSync(customHome, { recursive: true, force: true });
    }
  });

  test("fails early without running container actions when the host port is already occupied", async () => {
    const fake = fakeRuntime();
    await expect(
      postgres({ runtime: fake.runtime, layout: at, port: 5433, portInUse: async () => true }).install(),
    ).rejects.toThrow("127.0.0.1:5433");
    expect(fake.calls.map((call) => call.argv[0])).toEqual(["inspect"]);

    const stoppedFake = fakeRuntime({ exists: true });
    const stoppedRuntime: ContainerRuntime = {
      ...stoppedFake.runtime,
      inspect: async (name) => {
        stoppedFake.calls.push({ argv: ["inspect", name] });
        return { name, running: false, labels: { "patrol.prefix": "patrol" }, address: null };
      },
    };
    await expect(
      postgres({ runtime: stoppedRuntime, layout: at, portInUse: async () => true }).install(),
    ).rejects.toThrow("postgres.port");
    expect(stoppedFake.calls.map((call) => call.argv[0])).toEqual(["inspect"]);

    // When our own container is already running on that port, install keeps it without failing.
    const runningFake = fakeRuntime({ exists: true });
    await postgres({ runtime: runningFake.runtime, layout: at, portInUse: async () => true }).install();
    expect(runningFake.calls.filter((call) => call.argv[0] === "run")).toEqual([]);
  });

  test("isPortInUse detects a bound loopback socket and clears after close", async () => {
    const server = createServer();
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("Expected TCP address");
    try {
      expect(await isPortInUse(address.port)).toBe(true);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    }
    expect(await isPortInUse(address.port)).toBe(false);
  });
});

describe("provisioning a module", () => {
  const empty = fakeRuntime();
  const fresh = { ...empty.runtime, inspect: async () => null };

  test("creates the role, the database, revokes public connect and writes the URL privately", async () => {
    const component = postgres({ runtime: fresh, layout: at });
    expect(await component.provision("omnipatrol")).toBe("created");
    const statements = empty.calls.flatMap((call) => (call.stdin ? [call.stdin.trim()] : []));
    expect(statements[0]).toContain("select 1 from pg_roles where rolname = 'omnipatrol'");
    expect(statements.some((line) => line.startsWith("create role omnipatrol with login password"))).toBe(true);
    expect(statements).toContain(`create database ${databaseOf("omnipatrol")} owner omnipatrol;`);
    expect(statements).toContain("revoke connect on database omnipatrol from public;");
    expect(statements).toContain("grant connect on database omnipatrol to omnipatrol;");

    const target = secretsOf(at, "omnipatrol");
    expect(statSync(target.path).mode & 0o777).toBe(0o600);
    const value = readFileSync(target.path, "utf8");
    expect(value.startsWith(`PATROL_OMNIPATROL_DATABASE_URL=postgres://omnipatrol:`)).toBe(true);
    // The password is in the file and in stdin, never in an argument or in what the component returns.
    const secret = value.split(":")[2]?.split("@")[0] ?? "";
    expect(secret.length).toBeGreaterThan(20);
    for (const call of empty.calls) expect(call.argv.join(" ")).not.toContain(secret);
    expect(JSON.stringify(component)).not.toContain(secret);
  });

  test("a module already provisioned is kept as it is", async () => {
    const target = secretsOf(at, "contextpatrol");
    const url = urlOf("contextpatrol", "p".repeat(48), "contextpatrol");
    writeFileSync(target.path, `${target.variable}=${url}\n`, { mode: 0o600 });
    const again = fakeRuntime({ answers: { "select 1 from pg_roles": "1", "select 1 from pg_database": "1" } });
    const runtime = { ...again.runtime, inspect: async () => null };
    expect(await postgres({ runtime, layout: at }).provision("contextpatrol")).toBe("kept");
    expect(readFileSync(target.path, "utf8")).toBe(`${target.variable}=${url}\n`);
    expect(again.calls.filter((call) => call.stdin?.includes("create role"))).toEqual([]);
  });
});

describe("backup and restore", () => {
  test("a dump is written in the installation's folder, and a path outside it is refused", async () => {
    const fake = fakeRuntime();
    // The engine writes the dump on the host through the mounted folder; the fake writes it too.
    const writing = {
      ...fake.runtime,
      async exec(name: string, argv: readonly string[], options?: { stdin?: string }) {
        const result = await fake.runtime.exec(name, argv, options);
        const at = argv.indexOf("--file");
        const target = at === -1 ? "" : (argv[at + 1] ?? "");
        if (target.startsWith("/backups/"))
          writeFileSync(join(home, ".patrol/backups", target.slice("/backups/".length)), "dump");
        return result;
      },
    };
    const component = postgres({ runtime: writing, layout: at });
    const path = await component.backup("patrol");
    expect(path.startsWith(at.backups)).toBe(true);
    const dump = fake.calls.find((call) => call.argv.includes("pg_dump"));
    expect(dump?.argv.join(" ")).toContain("--file /backups/patrol-");
    expect(dump?.argv.join(" ")).toContain(`--dbname ${databaseOf("patrol")}`);
    expect(dump?.argv.join(" ")).toContain(`--username ${SUPERUSER}`);

    writeFileSync(path, "dump");
    await component.restore("patrol", path);
    const restore = fake.calls.find((call) => call.argv.includes("pg_restore"));
    expect(restore?.argv.join(" ")).toContain(`/backups/${path.split("/").at(-1) ?? ""}`);
    expect(restore?.argv.join(" ")).toContain("--clean --if-exists");
    await expect(component.restore("patrol", join(home, "elsewhere.dump"))).rejects.toThrow("live in");
  });
});

test("only a stopped container belonging to this installation is started before readiness", async () => {
  const fake = fakeRuntime({ exists: true });
  const stopped: ContainerRuntime = {
    ...fake.runtime,
    inspect: async (name) => ({ name, running: false, labels: { "patrol.prefix": "patrol" }, address: null }),
    start: async (name) => {
      fake.calls.push({ argv: ["start", name] });
    },
  };
  await postgres({ runtime: stopped, layout: at, portInUse: free }).install();
  const actions = fake.calls.map((call) => call.argv[0]);
  expect(actions).toContain("start");
  expect(actions.indexOf("start")).toBeLessThan(actions.lastIndexOf("exec"));
  expect(actions).not.toContain("run");
  const running = fakeRuntime({ exists: true });
  await postgres({ runtime: running.runtime, layout: at, portInUse: free }).install();
  expect(running.calls.map((call) => call.argv[0])).not.toContain("start");
  const other: ContainerRuntime = {
    ...stopped,
    inspect: async (name) => ({ name, running: false, labels: { "patrol.prefix": "other" }, address: null }),
  };
  fake.calls.length = 0;
  await expect(postgres({ runtime: other, layout: at, portInUse: free }).install()).rejects.toThrow("not part");
  expect(fake.calls).toEqual([]);
});

test("a stopped container with the wrong name or a failed start is never treated as ready", async () => {
  const fake = fakeRuntime({ exists: true });
  const other: ContainerRuntime = {
    ...fake.runtime,
    inspect: async () => ({ name: "different", running: false, labels: { "patrol.prefix": "patrol" }, address: null }),
  };
  await expect(postgres({ runtime: other, layout: at, portInUse: free }).install()).rejects.toThrow("not part");
  expect(fake.calls).toEqual([]);
  const broken: ContainerRuntime = {
    ...fake.runtime,
    inspect: async (name) => ({ name, running: false, labels: { "patrol.prefix": "patrol" }, address: null }),
    start: async () => {
      throw new Error("container start failed");
    },
  };
  await expect(postgres({ runtime: broken, layout: at, portInUse: free }).install()).rejects.toThrow("start failed");
  expect(fake.calls.some((call) => call.argv.includes("pg_isready"))).toBe(false);
});

test("confirmed purge addresses only the requested database and role", async () => {
  const fake = fakeRuntime({ exists: true });
  await postgres({ runtime: fake.runtime, layout: at }).purge("sample-module");
  expect(fake.calls.flatMap((call) => (call.stdin ? [call.stdin.trim()] : []))).toEqual([
    'drop database if exists "sample-module" with (force);',
    'drop role if exists "sample-module";',
  ]);
  await expect(postgres({ runtime: fake.runtime, layout: at }).purge("bad;name")).rejects.toThrow("Invalid module id");
});

test("purge refuses a foreign container before issuing database commands", async () => {
  const fake = fakeRuntime({ exists: true });
  const foreign: ContainerRuntime = {
    ...fake.runtime,
    inspect: async (name) => ({ name, running: true, labels: { "patrol.prefix": "other" }, address: null }),
  };
  await expect(postgres({ runtime: foreign, layout: at }).purge("sample")).rejects.toThrow("not part");
  expect(fake.calls).toEqual([]);
});

test("a foreign volume or network is never reused by an isolated namespace", async () => {
  for (const kind of ["volume", "network"] as const) {
    const fake = fakeRuntime();
    const foreign = { name: "foreign", labels: { "patrol.prefix": "other" } };
    const runtime = {
      ...fake.runtime,
      inspectVolume: async () => (kind === "volume" ? foreign : null),
      inspectNetwork: async () => (kind === "network" ? foreign : null),
    };
    await expect(postgres({ runtime, layout: at, prefix: "ci-a", portInUse: free }).install()).rejects.toThrow(
      "not part",
    );
    expect(fake.calls.some((call) => call.argv[0] === "run")).toBe(false);
  }
});

test("a homonym without a label is refused by every installation, the default one included", async () => {
  const fake = fakeRuntime();
  const calls: string[][] = [];
  const runtime = {
    ...fake.runtime,
    inspectVolume: async (name: string) => ({ name, labels: {} }),
    inspectNetwork: async (name: string) => ({ name, labels: {} }),
    async stop(name: string) {
      calls.push(["stop", name]);
    },
    async remove(name: string) {
      calls.push(["remove", name]);
    },
  };
  // No label is not this installation's: the default installation refuses it as the namespaced one does, and nothing of
  // it is stopped, removed or relabelled.
  await expect(postgres({ runtime, layout: at, portInUse: free }).install()).rejects.toThrow(
    "does not carry patrol.prefix=patrol",
  );
  await expect(postgres({ runtime, layout: at, prefix: "ci-a", portInUse: free }).install()).rejects.toThrow(
    "does not carry patrol.prefix=ci-a",
  );
  expect(calls).toEqual([]);
});

test("a container with another installation's label is refused", async () => {
  const fake = fakeRuntime();
  const runtime = {
    ...fake.runtime,
    inspectVolume: async (name: string) => ({ name, labels: { "patrol.prefix": "patrol" } }),
    inspectNetwork: async (name: string) => ({ name, labels: { "patrol.prefix": "patrol" } }),
    inspect: async (name: string) => ({ name, running: true, labels: { "patrol.prefix": "other" }, address: null }),
  };
  await expect(postgres({ runtime, layout: at, portInUse: free }).install()).rejects.toThrow(
    "does not carry patrol.prefix=patrol",
  );
});

/**
 * The official image initializes a new volume behind a temporary server that listens on its Unix socket alone, shuts
 * it down, and only then starts the definitive one. A probe of the socket passes inside that window, and the statement
 * that follows falls into the shutdown — which is what readiness has to refuse.
 */
test("the readiness probe asks the TCP port only the definitive server listens on", () => {
  expect(READY_PROBE).toEqual([
    "pg_isready",
    "--host",
    "127.0.0.1",
    "--port",
    "5432",
    "--username",
    SUPERUSER,
    "--quiet",
  ]);
  expect(READY_PROBE).not.toContain("/var/run/postgresql");
});

test("a server that answers on its socket and not on TCP never becomes ready", async () => {
  const fake = fakeRuntime({
    exists: true,
    probe: (argv) =>
      argv.includes("/var/run/postgresql") ? { code: 0, out: "", err: "" } : { code: 2, out: "", err: "no response" },
  });
  const component = postgres({ runtime: fake.runtime, layout: at, portInUse: free });
  expect(await component.ready()).toBe(false);
  const slept: number[] = [];
  await expect(
    waitUntilReady("patrol-postgres", () => component.ready(), {
      attempts: 4,
      sleep: async (ms) => {
        slept.push(ms);
      },
    }),
  ).rejects.toThrow("patrol-postgres did not become ready");
  expect(slept).toEqual([500, 500, 500, 500]);
  // The socket is never what decides: a probe that passes there is exactly the window that lies.
  expect(fake.calls.some((call) => call.argv.includes("/var/run/postgresql"))).toBe(false);
});

test("a server that answers on TCP is ready, and the wait stops asking", async () => {
  const fake = fakeRuntime({ exists: true });
  const component = postgres({ runtime: fake.runtime, layout: at, portInUse: free });
  expect(await component.ready()).toBe(true);
  await component.wait(3);
  expect(fake.calls.filter((call) => call.argv.includes("pg_isready")).length).toBeGreaterThan(0);
});

test("ready is the definitive server answering twice in a row, not once", async () => {
  const slept: number[] = [];
  const sleep = async (ms: number) => {
    slept.push(ms);
  };
  // Three refusals, then the server that stays up: two successes in a row end the wait.
  let asked = 0;
  await waitUntilReady("patrol-postgres", async () => ++asked > 3, { sleep });
  expect(asked).toBe(5);
  expect(slept).toEqual([500, 500, 500, 500]);

  // One answer, a shutdown, one answer: a single success is the trap, so this never becomes ready.
  asked = 0;
  slept.length = 0;
  await expect(
    waitUntilReady("patrol-postgres", async () => ++asked % 2 === 1, { attempts: 6, sleep }),
  ).rejects.toThrow("patrol-postgres did not become ready");
  expect(asked).toBe(6);
});
