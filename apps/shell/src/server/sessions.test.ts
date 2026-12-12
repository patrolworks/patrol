import { expect, test } from "bun:test";
import { testDatabase } from "../../../../contract/database/testing.ts";
import { openShellDb } from "./db.ts";
import { createSession, destroySession, getSession } from "./sessions.ts";
import { addUser, verifyLogin } from "./users.ts";

test("stores only the digest and enforces idle and absolute session lifetimes", async () => {
  const fixture = await testDatabase();
  const db = await openShellDb(fixture.url);
  try {
    const password = crypto.randomUUID();
    await addUser(db, { username: "viewer", password, role: "viewer" });
    const user = await verifyLogin(db, "viewer", password);
    if (!user) throw new Error("user missing");
    const session = await createSession(db, user.id, 100);
    const rows = await db`select * from sessions`;
    expect(JSON.stringify(rows)).not.toContain(session.id);
    expect(await getSession(db, session.id, 7299)).toMatchObject({ username: "viewer", role: "viewer" });
    expect(await getSession(db, session.id, 14499)).toBeNull();
    const long = await createSession(db, user.id, 100);
    for (let time = 6100; time < 43300; time += 6000) expect(await getSession(db, long.id, time)).not.toBeNull();
    expect(await getSession(db, long.id, 43300)).toBeNull();
    expect(await getSession(db, crypto.randomUUID(), 100)).toBeNull();
    const revoked = await createSession(db, user.id, 100);
    await destroySession(db, revoked.id);
    expect(await getSession(db, revoked.id, 100)).toBeNull();
  } finally {
    await db.end();
    await fixture.drop();
  }
});
