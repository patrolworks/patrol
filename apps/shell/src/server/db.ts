import { SQL } from "bun";
import { migrate } from "../../../../contract/database/migrate.ts";
import { wrapped } from "./failure.ts";

export async function openShellDb(url: string): Promise<SQL> {
  const db = new SQL(url);
  try {
    await migrate(db, [
      { version: 1, sql: await Bun.file(new URL("./migrations/0001_init.sql", import.meta.url)).text() },
    ]);
    return db;
  } catch (error) {
    await db.end();
    throw wrapped("Unable to initialize the shell database", error);
  }
}
