import { fakePatrolConfig } from "./support.ts";
/** The database commands, over a fake runtime: what each one runs, what it prints, and what it must never print. */

import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ContainerInfo, ContainerRuntime, RunSpec } from "../contract/runtime/index.ts";
import { dbCommand, dbTest, moduleOf, parseArgs, TEST_CONTAINER, TEST_PORT, testDatabase } from "./db.ts";
import { layout } from "./layout.ts";
import { secretsOf } from "./postgres.ts";

const home = mkdtempSync(join(tmpdir(), "patrol-db-"));
afterAll(() => rmSync(home, { recursive: true, force: true }));

function fakeRuntime(baseHome = home, startWithContainer = false) {
  const calls: string[][] = [];
  const stdins: string[] = [];
  const specs: RunSpec[] = [];
  let exists = startWithContainer;
  const runtime: ContainerRuntime = {
    kind: "docker",
    cli: "docker",
    async image(reference) {
      calls.push(["image", reference]);
    },
    async network(name) {
      calls.push(["network", name]);
    },
    async volume(name) {
      calls.push(["volume", name]);
    },
    async run(spec) {
      specs.push(spec);
      calls.push(["run", spec.name]);
      exists = true;
    },
    async exec(name, argv) {
      calls.push(["exec", name, ...argv]);
      // The statement arrives as a private file under the mounted folder; a dump is written the same way.
      const at = argv.indexOf("--file");
      const target = at === -1 ? "" : (argv[at + 1] ?? "");
      const file = target.startsWith("/backups/")
        ? join(baseHome, ".patrol/backups", target.slice("/backups/".length))
        : "";
      if (file && argv.includes("psql")) stdins.push(readFileSync(file, "utf8"));
      if (file && argv.includes("pg_dump")) writeFileSync(file, "dump");
      return { code: 0, out: "", err: "" };
    },
    async inspectVolume() {
      return null;
    },
    async inspectNetwork() {
      return null;
    },
    async start(name) {
      calls.push(["start", name]);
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
      return { code: 0, out: "", err: "" };
    },
    async stop(name) {
      calls.push(["stop", name]);
    },
    async inspect(name): Promise<ContainerInfo | null> {
      calls.push(["inspect", name]);
      if (!exists) return null;
      const test = testDatabase(layout(baseHome));
      const owner = name === test.name ? test.owner : "patrol";
      return { name, running: true, labels: { "patrol.prefix": owner }, address: null };
    },
    async remove(name) {
      calls.push(["remove", name]);
      exists = false;
    },
  };
  return { runtime, calls, stdins, specs };
}

const run = async (argv: string[]) => {
  const printed: string[] = [];
  // The database commands address a shared Postgres that is already installed; only `db test` starts its own.
  const fake = fakeRuntime(home, true);
  const code = await dbCommand(argv, {
    runtime: fake.runtime,
    layout: layout(home),
    say: (line) => printed.push(line),
  });
  return { code, printed, calls: fake.calls, stdins: fake.stdins };
};

describe("the arguments", () => {
  test("--runtime is read anywhere, and an unknown engine is refused with the usage", () => {
    expect(parseArgs(["provision", "omnipatrol", "--runtime", "docker"])).toEqual({
      command: "provision",
      rest: ["omnipatrol"],
      runtime: "docker",
    });
    expect(parseArgs(["--runtime", "auto", "backup", "patrol"]).runtime).toBe("auto");
    expect(() => parseArgs(["--runtime", "podman"])).toThrow("unknown runtime");
  });

  test("a module that is not one of the family is refused by name", () => {
    expect(moduleOf("tracepatrol")).toBe("tracepatrol");
    expect(() => moduleOf("other")).toThrow("choose from");
    expect(() => moduleOf(undefined)).toThrow("usage:");
  });
});

describe("provision", () => {
  test("prints only what changed, and the URL lands in the module's private secrets file", async () => {
    const { code, printed, calls, stdins } = await run(["provision", "omnipatrol"]);
    expect(code).toBe(0);
    expect(printed).toEqual(["omnipatrol: database created"]);
    const target = secretsOf(layout(home), "omnipatrol");
    expect(statSync(target.path).mode & 0o777).toBe(0o600);
    const secret = readFileSync(target.path, "utf8").split(":")[2]?.split("@")[0] ?? "";
    expect(secret.length).toBeGreaterThan(20);
    // The password is in the file and in the statement (stdin), never in an argument and never printed.
    expect(printed.join(" ")).not.toContain(secret);
    for (const call of calls) expect(call.join(" ")).not.toContain(secret);
    expect(stdins.join(" ")).toContain(secret);
  });

  test("provision writes URL with custom postgres.port from patrol.yaml", async () => {
    const customHome = mkdtempSync(join(tmpdir(), "patrol-db-custom-"));
    try {
      const customAt = layout(customHome);
      mkdirSync(customAt.configDir, { recursive: true });
      writeFileSync(customAt.config, fakePatrolConfig("postgres:\n  port: 5433\n"));
      const fake = fakeRuntime(customHome, true);
      const printed: string[] = [];
      const code = await dbCommand(["provision", "omnipatrol"], {
        runtime: fake.runtime,
        layout: customAt,
        say: (line) => printed.push(line),
      });
      expect(code).toBe(0);
      expect(readFileSync(secretsOf(customAt, "omnipatrol").path, "utf8")).toContain("@127.0.0.1:5433/omnipatrol");
    } finally {
      rmSync(customHome, { recursive: true, force: true });
    }
  });
});

describe("backup and restore", () => {
  test("prints the path of the dump and refuses a dump outside the installation", async () => {
    const { printed } = await run(["backup", "patrol"]);
    expect(printed[0]?.endsWith(".dump")).toBe(true);
    await expect(run(["restore", "patrol"])).rejects.toThrow("usage:");
    writeFileSync(join(home, "elsewhere.dump"), "dump");
    await expect(run(["restore", "patrol", join(home, "elsewhere.dump")])).rejects.toThrow("live in");
  });
});

describe("db test", () => {
  test("a disposable container, and only the export line is printed", async () => {
    const printed: string[] = [];
    const fake = fakeRuntime();
    expect(
      await dbTest([], {
        runtime: fake.runtime,
        layout: layout(home),
        say: (line) => printed.push(line),
        portInUse: async () => false,
        sleep: async () => {},
      }),
    ).toBe(0);
    expect(fake.specs[0]?.name).toBe(TEST_CONTAINER);
    expect(fake.specs[0]?.publish).toEqual([`127.0.0.1:${TEST_PORT}:5432`]);
    expect(printed).toHaveLength(1);
    expect(printed[0]).toMatch(
      /^export PATROL_TEST_POSTGRES_URL='postgres:\/\/postgres:[0-9a-f]{32}@127\.0\.0\.1:55432\/postgres'$/,
    );
    // The environment file of the container is private and holds the same password the line carries.
    const envFile = fake.specs[0]?.envFile ?? "";
    expect(statSync(envFile).mode & 0o777).toBe(0o600);
    expect(readFileSync(envFile, "utf8")).toMatch(/^POSTGRES_PASSWORD=[0-9a-f]{32}\n$/);

    const again: string[] = [];
    await dbTest([], {
      runtime: fake.runtime,
      layout: layout(home),
      say: (line) => again.push(line),
      portInUse: async () => false,
      sleep: async () => {},
    });
    expect(again).toEqual(printed);
    expect(fake.calls.filter((call) => call[0] === "run")).toHaveLength(1);

    const down: string[] = [];
    await dbTest(["down"], {
      runtime: fake.runtime,
      layout: layout(home),
      say: (line) => down.push(line),
      portInUse: async () => false,
      sleep: async () => {},
    });
    expect(down).toEqual(["the disposable database is gone"]);
    expect(fake.calls.at(-1)?.[0]).toBe("remove");
  });
});

describe("the db commands are reachable from the deploy entry", () => {
  test("`main.ts db` runs the database commands, and an unknown one answers with the db usage", () => {
    const run = Bun.spawnSync([process.execPath, join(import.meta.dir, "main.ts"), "db", "bogus"], {
      env: { PATH: process.env.PATH ?? "", HOME: mkdtempSync(join(tmpdir(), "patrol-db-main-")) },
    });
    expect(run.stdout.toString()).toContain("usage: db provision <module>");
    expect(run.exitCode).toBe(1);
  });
});

test("the temporary database never stops or removes a foreign container, and refuses a homonym without a label", async () => {
  for (const labels of [{ "patrol.prefix": "other" }, {}]) {
    const fake = fakeRuntime();
    const runtime = {
      ...fake.runtime,
      inspect: async (name: string) => ({ name, running: true, labels, address: null }),
    };
    await expect(
      dbTest(["down"], {
        runtime,
        layout: layout(home),
        say: () => {},
        portInUse: async () => false,
        sleep: async () => {},
      }),
    ).rejects.toThrow("is not part of this installation");
    expect(fake.calls.some((call) => call[0] === "stop" || call[0] === "remove")).toBe(false);
  }
});

/** A port whose holders this test decides: each call to the probe takes the next answer, the last one repeating. */
function portProbe(answers: boolean[]) {
  let index = 0;
  const asked: number[] = [];
  const probe = async (port: number) => {
    asked.push(port);
    const answer = answers[Math.min(index, answers.length - 1)];
    index += 1;
    return answer ?? false;
  };
  return { probe, asked };
}

test("the disposable database reuses the container that is there, and starts it when it is stopped", async () => {
  for (const running of [true, false]) {
    const fake = fakeRuntime();
    const runtime = {
      ...fake.runtime,
      inspect: async (name: string) => ({
        name,
        running,
        labels: { "patrol.prefix": testDatabase(layout(home)).owner },
        address: null,
      }),
    };
    const printed: string[] = [];
    const code = await dbTest(["up"], {
      runtime,
      layout: layout(home),
      say: (line) => printed.push(line),
      // The test answers for the machine: a host with something on the default port is what this suite must survive.
      portInUse: async () => false,
      sleep: async () => {},
    });
    expect(code).toBe(0);
    // Nothing is run under a name that exists: a stopped container of this installation is started, not recreated.
    expect(fake.calls.some((call) => call[0] === "run")).toBe(false);
    expect(fake.calls.some((call) => call[0] === "start")).toBe(!running);
    expect(printed.join("\n")).toContain("PATROL_TEST_POSTGRES_URL=");
  }
});

test("a port the engine has not released yet is waited for, and the database is started after it", async () => {
  const fake = fakeRuntime();
  const { probe, asked } = portProbe([true, true, false]);
  const code = await dbTest(["up"], {
    runtime: fake.runtime,
    layout: layout(home),
    say: () => {},
    portInUse: probe,
    sleep: async () => {},
  });
  expect(code).toBe(0);
  // The port was asked about before the container was started, and the run came after the answer was free.
  expect(asked.length).toBeGreaterThanOrEqual(3);
  expect(asked.every((port) => port === TEST_PORT)).toBe(true);
  expect(fake.calls.filter((call) => call[0] === "run")).toHaveLength(1);
});

test("a port held by something else is named, and no container is started into it", async () => {
  const fake = fakeRuntime();
  const { probe } = portProbe([true]);
  await expect(
    dbTest(["up"], {
      runtime: fake.runtime,
      layout: layout(home),
      say: () => {},
      portInUse: probe,
      sleep: async () => {},
    }),
  ).rejects.toThrow(`127.0.0.1:${TEST_PORT} is held by something that is not ${TEST_CONTAINER}`);
  expect(fake.calls.some((call) => call[0] === "run")).toBe(false);
});

test("removing the disposable database waits for its port, so the next start does not meet it", async () => {
  const fake = fakeRuntime();
  await dbTest(["up"], { runtime: fake.runtime, layout: layout(home), say: () => {}, portInUse: async () => false });
  const { probe, asked } = portProbe([true, false]);
  const printed: string[] = [];
  const code = await dbTest(["down"], {
    runtime: fake.runtime,
    layout: layout(home),
    say: (line) => printed.push(line),
    portInUse: probe,
    sleep: async () => {},
  });
  expect(code).toBe(0);
  // The container went first, and the port was waited for after it.
  const removed = fake.calls.findIndex((call) => call[0] === "remove");
  expect(removed).toBeGreaterThanOrEqual(0);
  expect(asked.length).toBeGreaterThanOrEqual(2);
  expect(printed.join("\n")).toContain("the disposable database is gone");
});

test("the port is the configured one when there is a configuration, and the family's default otherwise", async () => {
  // The default installation publishes the fixed port the family always used.
  const plain = fakeRuntime();
  await dbTest(["up"], { runtime: plain.runtime, layout: layout(home), say: () => {}, portInUse: async () => false });
  expect(plain.specs.at(-1)?.publish).toEqual([`127.0.0.1:${TEST_PORT}:5432`]);
  // A namespaced installation brings a test port of its own, and that is the one published.
  const configured = mkdtempSync(join(tmpdir(), "patrol-db-port-"));
  try {
    const at = layout(configured);
    mkdirSync(at.configDir, { recursive: true });
    writeFileSync(
      at.config,
      fakePatrolConfig("namespace: dbx\npostgres:\n  port: 55441\n  test_port: 55477\nshell:\n  port: 32411\n"),
    );
    const fake = fakeRuntime(configured);
    await dbTest(["up"], { runtime: fake.runtime, layout: at, say: () => {}, portInUse: async () => false });
    expect(fake.specs.at(-1)?.publish).toEqual(["127.0.0.1:55477:5432"]);
  } finally {
    rmSync(configured, { recursive: true, force: true });
  }
});

test("a port that stays taken after the removal is named, not reported as a database that is gone", async () => {
  const fake = fakeRuntime();
  await dbTest(["up"], { runtime: fake.runtime, layout: layout(home), say: () => {}, portInUse: async () => false });
  const printed: string[] = [];
  const code = await dbTest(["down"], {
    runtime: fake.runtime,
    layout: layout(home),
    say: (line) => printed.push(line),
    portInUse: async () => true,
    sleep: async () => {},
  });
  expect(code).toBe(0);
  const said = printed.join("\n");
  expect(said).toContain(`WARNING: 127.0.0.1:${TEST_PORT} is still held after ${TEST_CONTAINER} was removed`);
  expect(said).toContain("postgres.test_port");
});

test("a stopped container of the installation is not started into a port a stranger holds", async () => {
  const fake = fakeRuntime();
  const runtime = {
    ...fake.runtime,
    inspect: async (name: string) => ({
      name,
      running: false,
      labels: { "patrol.prefix": testDatabase(layout(home)).owner },
      address: null,
    }),
  };
  await expect(
    dbTest(["up"], {
      runtime,
      layout: layout(home),
      say: () => {},
      portInUse: async () => true,
      sleep: async () => {},
    }),
  ).rejects.toThrow(
    `127.0.0.1:${TEST_PORT} is held by something that is not ${TEST_CONTAINER}: stop it, or set postgres.test_port`,
  );
  // Nothing was started: the sentence comes before the engine's own refusal, and nothing is left half-done.
  expect(fake.calls.some((call) => call[0] === "start")).toBe(false);
});

test("the command line runs after every declaration of the module, so no constant is read before it exists", () => {
  const source = readFileSync(join(import.meta.dir, "db.ts"), "utf8");
  // `main` runs while the module is still being evaluated: a constant declared below it would be in its temporal dead zone.
  const main = source.indexOf("if (import.meta.main)");
  expect(main).toBeGreaterThan(-1);
  expect(source.indexOf("PORT_RELEASE_ATTEMPTS")).toBeLessThan(main);
});

test("the command line block is the last thing in the module, after every declaration it runs", () => {
  const source = readFileSync(join(import.meta.dir, "db.ts"), "utf8");
  // A block that starts before a declaration would run that name in its temporal dead zone, as `PORT_RELEASE_ATTEMPTS`
  // did: `bun run db:test up` failed before it reached the container.
  expect(source.indexOf("if (import.meta.main)")).toBeGreaterThan(source.indexOf("export function testUrl"));
  expect(source.trimEnd().endsWith("process.exitCode = 2;\n  }\n}")).toBe(true);
});
