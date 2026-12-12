import { expect, test } from "bun:test";
import { existsSync, mkdirSync, readdirSync, readFileSync, readlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { moduleHost } from "./machine.ts";
import { fakeMachine, NEW, OLD } from "./support.ts";

test("a prepared module upgrades and verifies only through its own manifest", async () => {
  const m = fakeMachine();
  m.installed("alpha", OLD);
  for (const sha of [OLD, NEW]) {
    const tree = m.release("alpha", sha);
    mkdirSync(tree, { recursive: true });
    const fixture = JSON.parse(readFileSync("contract/module/example.json", "utf8"));
    fixture.id = "alpha";
    fixture.database = null;
    fixture.offers = undefined;
    fixture.lifecycle = {
      configure: "alpha-configure",
      install: "alpha-install",
      upgrade: "alpha-upgrade",
      rollback: "alpha-rollback",
      verify: "alpha-verify",
      backup: "alpha-backup",
      drain: "alpha-drain",
    };
    writeFileSync(join(tree, "patrol.module.json"), JSON.stringify(fixture));
  }
  const host = moduleHost(m.deps, "alpha");
  await host.drain(true);
  await host.backup();
  await host.install(NEW);
  await host.verify();
  await host.drain(false);
  expect(readlinkSync(m.at.current("alpha"))).toBe(m.release("alpha", NEW));
  expect(m.lines().filter((line) => line.startsWith("sh -c"))).toEqual([
    `sh -c alpha-drain on (~/.patrol/releases/alpha/${OLD})`,
    `sh -c alpha-backup (~/.patrol/current/alpha)`,
    `sh -c alpha-configure (~/.patrol/releases/alpha/${NEW})`,
    `sh -c alpha-upgrade (~/.patrol/releases/alpha/${NEW})`,
    `sh -c alpha-verify (~/.patrol/current/alpha)`,
    `sh -c alpha-drain off (~/.patrol/releases/alpha/${OLD})`,
  ]);
});

test("an upgrade keeps the selected installed port even if the new default changes", async () => {
  const m = fakeMachine();
  m.installed("alpha", OLD);
  writeFileSync(m.at.installed("alpha"), JSON.stringify({ sha: OLD, previous: null, url: "http://127.0.0.1:4321" }));
  for (const [sha, port] of [
    [OLD, 4321],
    [NEW, 5000],
  ] as const) {
    const tree = m.release("alpha", sha);
    mkdirSync(tree, { recursive: true });
    const fixture = JSON.parse(readFileSync("contract/module/example.json", "utf8"));
    fixture.id = "alpha";
    fixture.listen.port = port;
    writeFileSync(join(tree, "patrol.module.json"), JSON.stringify(fixture));
  }
  await moduleHost(m.deps, "alpha").install(NEW);
  const directory = join(m.home, "Library/LaunchAgents");
  const file = readdirSync(directory).find((name) => name.startsWith("com.patrol.alpha-example."));
  if (!file) throw new Error("Expected service definition");
  const unit = readFileSync(join(directory, file), "utf8");
  expect(unit).toContain("PATROL_ALPHA_PORT=4321");
  expect(unit).not.toContain("PATROL_ALPHA_PORT=5000");
});

test("an upgrade of a module with a database takes a pg_dump first, and one without does not", async () => {
  for (const database of ["postgres", null] as const) {
    const m = fakeMachine((line) =>
      /^(container|docker) inspect patrol-postgres$/.test(line)
        ? {
            out: JSON.stringify([
              { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
            ]),
          }
        : undefined,
    );
    m.installed("alpha", OLD);
    const tree = m.release("alpha", OLD);
    mkdirSync(tree, { recursive: true });
    const fixture = JSON.parse(readFileSync("contract/module/example.json", "utf8"));
    fixture.id = "alpha";
    fixture.database = database;
    writeFileSync(join(tree, "patrol.module.json"), JSON.stringify(fixture));
    await moduleHost(m.deps, "alpha").backup();
    const dumped = m.lines().some((line) => line.includes("pg_dump") && line.includes("alpha"));
    expect([database, dumped]).toEqual([database, database === "postgres"]);
    const dumps = existsSync(m.at.backups) ? readdirSync(m.at.backups).filter((name) => name.startsWith("alpha-")) : [];
    expect(dumps.length).toBe(database ? 1 : 0);
  }
});
