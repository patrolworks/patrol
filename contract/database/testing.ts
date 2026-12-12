import { SQL } from "bun";

export async function testDatabase(): Promise<{ url: string; sql: SQL; drop(): Promise<void> }> {
  const source = process.env.PATROL_TEST_POSTGRES_URL;
  if (!source)
    throw new Error(
      "Start a disposable PostgreSQL 17 container as described in README.md, then set PATROL_TEST_POSTGRES_URL to its administrative URL.",
    );
  const name = `patrol_test_${crypto.randomUUID().replaceAll("-", "")}`;
  const admin = new SQL(source);
  const url = new URL(source);
  url.pathname = `/${name}`;
  try {
    await admin.unsafe(`CREATE DATABASE "${name}"`);
  } catch {
    await admin.end();
    throw new Error("Could not create the disposable test database");
  }
  const sql = new SQL(url.toString());
  return {
    url: url.toString(),
    sql,
    async drop() {
      try {
        await sql.end();
        await admin.unsafe(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
      } finally {
        await admin.end();
      }
    },
  };
}
