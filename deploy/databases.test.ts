import { fakePatrolConfig } from "./support.ts";
/** The base databases, over the fake machine: the order, idempotency, and that only the shell is provisioned. */

import { expect, test } from "bun:test";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { installDatabases, scrubSecret, withTestDatabase } from "./databases.ts";
import { TEST_PORT } from "./db.ts";
import { databaseOf, SECRETS_FILE, secretsOf, urlOf } from "./postgres.ts";
import { fakeMachine } from "./support.ts";

/** Answers the engine the way a machine with nothing installed would: no container, and `psql` saying nothing exists. */
const empty = () => {
  let created = false;
  return (line: string) => {
    if (line.includes("run --detach")) created = true;
    if (line.includes("inspect patrol-postgres"))
      return created
        ? {
            code: 0,
            out: JSON.stringify([
              { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
            ]),
          }
        : { code: 1, err: "Error: not found" };
    if (line.includes("inspect")) return { code: 1, err: "Error: not found" };
    return { code: 0, out: "" };
  };
};

test("a first install starts the shared Postgres and provisions only the shell database", async () => {
  const m = fakeMachine(empty());
  const outcome = await installDatabases({ ...m.deps, runtime: "apple" });
  expect(outcome.provisioned).toBe("created");

  const lines = m.lines();
  // Verify network and volume ownership before inspecting the container or creating any resource.
  expect(lines[0]).toContain("network inspect patrol");
  expect(lines[1]).toContain("volume inspect patrol_postgres");
  expect(lines[2]).toContain("inspect patrol-postgres");
  expect(lines.some((line) => line.includes("image pull docker.io/library/postgres:17"))).toBe(true);
  expect(lines.some((line) => line.includes("volume inspect patrol_postgres"))).toBe(true);
  expect(lines.some((line) => line.includes("volume create --label patrol.prefix=patrol"))).toBe(true);
  const run = m.calls.find((call) => call.line.includes("run --detach"));
  expect(run?.line).toContain("--publish 127.0.0.1:5432:5432");
  expect(run?.line).toContain("--volume patrol_postgres:/var/lib/postgresql/data");
  expect(run?.line).toContain("--label patrol.prefix=patrol");
  expect(run?.line).not.toContain("PASSWORD");

  // The superuser password is in a private file the container reads, never in a command.
  // The fake machine prints paths with `~`; the file is in the installation's own folder.
  const shown = run?.line.split("--env-file ")[1]?.split(" ")[0] ?? "";
  expect(shown.endsWith("postgres.env")).toBe(true);
  const envFile = join(m.at.root, "postgres.env");
  expect(readFileSync(envFile, "utf8")).toMatch(
    /^POSTGRES_PASSWORD=p[0-9a-f]{48}\nPGDATA=\/var\/lib\/postgresql\/data\/pgdata\n$/,
  );
  expect(m.lines().join(" ")).not.toMatch(/p[0-9a-f]{48}/);

  // Only the shell's database: no other module gets a role or a URL here.
  const target = secretsOf(m.at, "patrol");
  expect(statSync(target.path).mode & 0o777).toBe(0o600);
  expect(
    readFileSync(target.path, "utf8").startsWith(`PATROL_SHELL_DATABASE_URL=postgres://${databaseOf("patrol")}:`),
  ).toBe(true);
  for (const module of ["omnipatrol", "tracepatrol", "contextpatrol"] as const) {
    expect(m.lines().join(" ")).not.toContain(`${module}-secrets.env`);
  }
  expect(urlOf("patrol", "x", "patrol")).toBe("postgres://patrol:x@127.0.0.1:5432/patrol");
});

test("a second install keeps the container and the password of the first", async () => {
  const m = fakeMachine(empty());
  await installDatabases({ ...m.deps, runtime: "apple" });
  const secretPath = join(m.at.configDir, SECRETS_FILE);
  const before = readFileSync(secretPath, "utf8");
  const shell = readFileSync(secretsOf(m.at, "patrol").path, "utf8");

  // The container is there, and the server already has the role and the database the first install made.
  const running = (line: string) =>
    line.includes("inspect")
      ? {
          code: 0,
          out: JSON.stringify([
            { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
          ]),
        }
      : line.includes("psql")
        ? { code: 0, out: "1" }
        : empty()(line);
  const again = fakeMachine(running);
  // The same home, so the files of the first install are the ones it reads.
  const outcome = await installDatabases({ ...m.deps, exec: again.deps.exec, runtime: "apple" });
  expect(outcome.provisioned).toBe("kept");
  expect(readFileSync(secretPath, "utf8")).toBe(before);
  expect(readFileSync(secretsOf(m.at, "patrol").path, "utf8")).toBe(shell);
  expect(again.lines().filter((line) => line.includes("run --detach"))).toEqual([]);
});

test("the same install on docker runs docker's commands, and the engine never depends on the machine running the test", async () => {
  const m = fakeMachine(empty());
  await installDatabases({ ...m.deps, runtime: "docker" });
  const lines = m.lines();
  expect(lines[0]).toContain("docker network inspect patrol");
  expect(lines[1]).toContain("docker volume inspect patrol_postgres");
  expect(lines[2]).toContain("docker inspect patrol-postgres");
  expect(lines.some((line) => line.includes("docker pull docker.io/library/postgres:17"))).toBe(true);
  expect(lines.some((line) => line.startsWith("container "))).toBe(false);
});

test("installDatabases uses postgres.port from patrol.yaml and fails early if occupied", async () => {
  const m = fakeMachine(empty());
  writeFileSync(m.at.config, fakePatrolConfig("postgres:\n  port: 5433\n"));
  await installDatabases({ ...m.deps, runtime: "docker" });
  const run = m.calls.find((call) => call.line.includes("run --detach"));
  expect(run?.line).toContain("--publish 127.0.0.1:5433:5432");
  expect(readFileSync(secretsOf(m.at, "patrol").path, "utf8")).toContain("@127.0.0.1:5433/patrol");

  const blocked = fakeMachine(empty());
  await expect(installDatabases({ ...blocked.deps, runtime: "docker", portInUse: async () => true })).rejects.toThrow(
    "127.0.0.1:5432",
  );
  expect(blocked.lines().filter((line) => line.includes("run --detach"))).toEqual([]);
});

/** A false credential, assembled so this file is not itself a secret. */
const fakeSecret = (...parts: string[]): string => parts.join("");
const password = fakeSecret(
  "k3d",
  "-",
  "n",
  "o",
  "t",
  "-",
  "a",
  "-",
  "s",
  "e",
  "c",
  "r",
  "e",
  "t",
  "-",
  '"',
  "\\",
  "@",
  ":",
  "/",
  "+",
);
const encodedPassword = encodeURIComponent(password);
const secretUrl = `postgres://user:${encodedPassword}@127.0.0.1:5432/db`;

test("the error scrub masks the raw url and the raw password", () => {
  const clean = scrubSecret(`url ${secretUrl} password ${password}`, secretUrl);
  expect(clean).not.toContain(secretUrl);
  expect(clean).not.toContain(password);
  expect(clean).toContain("[redacted]");
});

test("the error scrub masks the JSON-escaped form of the password", () => {
  const escaped = JSON.stringify(password).slice(1, -1);
  const clean = scrubSecret(`json ${escaped}`, secretUrl);
  expect(escaped).not.toBe(password);
  expect(clean).not.toContain(escaped);
});

test("the error scrub masks the URL-encoded form of the password", () => {
  const clean = scrubSecret(`uri ${encodedPassword}`, secretUrl);
  expect(encodedPassword).not.toBe(password);
  expect(clean).not.toContain(encodedPassword);
});

test("the error scrub masks both base64 forms of the password", () => {
  const base64 = Buffer.from(password, "utf8").toString("base64");
  const unpadded = base64.replaceAll("=", "");
  const clean = scrubSecret(`b64 ${base64} ${unpadded}`, secretUrl);
  expect(clean).not.toContain(base64);
  expect(clean).not.toContain(unpadded);
});

test("a short password is masked too, and a malformed url still masks the url as it came", () => {
  const short = fakeSecret("k", "3", "d");
  const shortUrl = `postgres://user:${short}@127.0.0.1:5432/db`;
  expect(scrubSecret(`short ${short}`, shortUrl)).not.toContain(short);
  expect(scrubSecret("around not-a-url", "not-a-url")).not.toContain("not-a-url");
});

test("the disposable database asks the caller's port probe, even with the default port really taken", async () => {
  // The runner's own case: a PostgreSQL of the job listens on the default test port, and the suite runs inside it. A probe
  // that answers "free" is the caller's, and the command must use it — the host's real probe would wait fifteen seconds
  // and then refuse a port that is not the database's.
  const occupant = (() => {
    try {
      const listener = Bun.listen({ hostname: "127.0.0.1", port: TEST_PORT, socket: { data() {} } });
      return listener;
    } catch {
      return null; // this machine already has something there: the injected probe is asserted all the same
    }
  })();
  const probes: number[] = [];
  const pauses: number[] = [];
  const m = fakeMachine(empty());
  try {
    const started = Date.now();
    const value = await withTestDatabase(
      {
        ...m.deps,
        runtime: "docker",
        portInUse: async (port: number) => {
          probes.push(port);
          return false;
        },
        sleep: async (ms: number) => {
          pauses.push(ms);
        },
      },
      async (url) => url,
    );
    expect(value).toContain("postgres://");
    // The caller's probe was consulted, and the command did not wait: the host's probe and the host's pause were not used.
    expect(probes.length).toBeGreaterThan(0);
    expect(probes.every((port) => port === TEST_PORT)).toBe(true);
    expect(pauses).toEqual([]);
    expect(Date.now() - started).toBeLessThan(5_000);
  } finally {
    occupant?.stop(true);
  }
});

test("a probe that says the port is taken makes the disposable database wait and then name it", async () => {
  const m = fakeMachine(empty());
  const pauses: number[] = [];
  await expect(
    withTestDatabase(
      {
        ...m.deps,
        runtime: "docker",
        portInUse: async () => true,
        sleep: async (ms: number) => {
          pauses.push(ms);
        },
      },
      async (url) => url,
    ),
  ).rejects.toThrow(`127.0.0.1:${TEST_PORT} is held by something that is not patrol-db-test`);
  // The wait is the caller's pause, and it happened: the budget is the command's, not the host's.
  expect(pauses.length).toBeGreaterThan(0);
  expect(pauses.every((ms) => ms === 250)).toBe(true);
});
