import { expect, test } from "bun:test";
import { SQL } from "bun";
import { migrate } from "./migrate.ts";
import { testDatabase } from "./testing.ts";

test("migrations apply once, reject out-of-order files, and serialize concurrent runners", async () => {
  const db = await testDatabase();
  try {
    const files = [
      { version: 1, sql: "create table things (id integer primary key)" },
      { version: 2, sql: "alter table things add column name text" },
    ];
    const counts = await Promise.all([migrate(db.sql, files), migrate(db.sql, files)]);
    expect(counts.sort()).toEqual([0, 2]);
    expect(await migrate(db.sql, files)).toBe(0);
    await expect(
      migrate(db.sql, [
        { version: 1, sql: files[0]!.sql },
        { version: 3, sql: "select 1" },
        { version: 2, sql: files[1]!.sql },
      ]),
    ).rejects.toThrow();
  } finally {
    await db.drop();
  }
});

test("two independent processes serialize migration application", async () => {
  const db = await testDatabase();
  try {
    const script = `import { SQL } from "bun"; import { migrate } from ${JSON.stringify(new URL("./migrate.ts", import.meta.url).href)}; const sql = new SQL(process.env.TEST_DATABASE_URL); try { console.log(await migrate(sql, [{ version: 1, sql: "create table samples (id integer primary key)" }])); } finally { await sql.end(); }`;
    const run = () =>
      Bun.spawn([process.execPath, "-e", script], {
        env: { ...process.env, TEST_DATABASE_URL: db.url },
        stdout: "pipe",
        stderr: "pipe",
      });
    const children = [run(), run()];
    const outputs = await Promise.all(
      children.map(async (child) => ({ code: await child.exited, out: await new Response(child.stdout).text() })),
    );
    expect(outputs.map((item) => item.code)).toEqual([0, 0]);
    expect(outputs.map((item) => item.out.trim()).sort()).toEqual(["0", "1"]);
  } finally {
    await db.drop();
  }
});

test("a failing migration rolls back only its own file and can be retried", async () => {
  const db = await testDatabase();
  try {
    const initial = { version: 1, sql: "create table records (id integer primary key)" };
    await expect(
      migrate(db.sql, [
        initial,
        { version: 2, sql: "alter table records add column note text; select missing_function()" },
      ]),
    ).rejects.toThrow();
    const history = (await db.sql`select version from schema_migrations order by version`) as { version: number }[];
    expect(history.map((row) => Number(row.version))).toEqual([1]);
    expect(await migrate(db.sql, [initial, { version: 2, sql: "alter table records add column note text" }])).toBe(1);
  } finally {
    await db.drop();
  }
});

test("a missing test database explains how to start one", async () => {
  const script = `import { testDatabase } from ${JSON.stringify(new URL("./testing.ts", import.meta.url).href)}; await testDatabase();`;
  const env = { ...process.env };
  delete env.PATROL_TEST_POSTGRES_URL;
  const child = Bun.spawn([process.execPath, "-e", script], { env, stdout: "pipe", stderr: "pipe" });
  const [code, error] = await Promise.all([child.exited, new Response(child.stderr).text()]);
  expect(code).not.toBe(0);
  expect(error).toContain("README.md");
  expect(error).toContain("PATROL_TEST_POSTGRES_URL");
});

test("a test failure can still drop its isolated database", async () => {
  const fixture = await testDatabase();
  const database = new URL(fixture.url).pathname.slice(1);
  await expect(
    (async () => {
      try {
        throw new Error("fixture failure");
      } finally {
        await fixture.drop();
      }
    })(),
  ).rejects.toThrow("fixture failure");
  const admin = new SQL(process.env.PATROL_TEST_POSTGRES_URL!);
  try {
    expect(await admin`select datname from pg_database where datname=${database}`).toEqual([]);
  } finally {
    await admin.end();
  }
});
