import { expect, test } from "bun:test";
import { checkConvention } from "../../../../contract/database/convention.ts";
import { testDatabase } from "../../../../contract/database/testing.ts";
import { openShellDb } from "./db.ts";
import { createSession, getSession } from "./sessions.ts";
import { addUser, setPassword, verifyLogin } from "./users.ts";

test("the shell migration follows the database convention and password changes revoke sessions", async () => {
  const fixture = await testDatabase();
  try {
    const source = await Bun.file(new URL("./migrations/0001_init.sql", import.meta.url)).text();
    expect(checkConvention(source)).toEqual([]);
    const db = await openShellDb(fixture.url);
    try {
      const password = crypto.randomUUID();
      await addUser(db, { username: "viewer", password, role: "viewer" });
      const user = await verifyLogin(db, "viewer", password);
      if (!user) throw new Error("user missing");
      const session = await createSession(db, user.id, 100);
      await setPassword(db, "viewer", crypto.randomUUID());
      expect(await getSession(db, session.id, 101)).toBeNull();
    } finally {
      await db.end();
    }
  } finally {
    await fixture.drop();
  }
});
