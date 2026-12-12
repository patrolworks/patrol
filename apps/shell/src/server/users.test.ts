import { expect, test } from "bun:test";
import { testDatabase } from "../../../../contract/database/testing.ts";
import { openShellDb } from "./db.ts";
import { createSession, getSession } from "./sessions.ts";
import { addUser, listUsers, setDisabled, setPassword, verifyLogin } from "./users.ts";

test("users validate credentials and store an argon2id hash", async () => {
  const fixture = await testDatabase();
  const db = await openShellDb(fixture.url);
  const password = crypto.randomUUID();
  try {
    await expect(addUser(db, { username: "?", password, role: "viewer" })).rejects.toThrow();
    await expect(addUser(db, { username: "valid", password: "x", role: "viewer" })).rejects.toThrow();
    await addUser(db, { username: "viewer", password, role: "viewer" });
    const rows = await db`select password_hash from users where username='viewer'`;
    expect(rows[0]!.password_hash).toStartWith("$argon2id$");
    expect(rows[0]!.password_hash).not.toContain(password);
    expect(await verifyLogin(db, "viewer", password)).toMatchObject({ username: "viewer", role: "viewer" });
    expect(await verifyLogin(db, "viewer", crypto.randomUUID())).toBeNull();
    expect(await verifyLogin(db, "absent", password)).toBeNull();
    expect(await listUsers(db)).toEqual([{ username: "viewer", role: "viewer", disabled: false }]);
    const replacement = crypto.randomUUID();
    await setPassword(db, "viewer", replacement);
    expect(await verifyLogin(db, "viewer", password)).toBeNull();
    await setDisabled(db, "viewer", true);
    expect(await verifyLogin(db, "viewer", replacement)).toBeNull();
  } finally {
    await db.end();
    await fixture.drop();
  }
});

test("changing a password ends open sessions and enforces the length limit", async () => {
  const fixture = await testDatabase();
  const db = await openShellDb(fixture.url);
  try {
    const password = crypto.randomUUID();
    await addUser(db, { username: "viewer", password, role: "viewer" });
    await expect(addUser(db, { username: "long", password: "x".repeat(4097), role: "viewer" })).rejects.toThrow();
    const user = await verifyLogin(db, "viewer", password);
    if (!user) throw new Error("user missing");
    const session = await createSession(db, user.id, 100);
    await setPassword(db, "viewer", crypto.randomUUID());
    expect(await getSession(db, session.id, 101)).toBeNull();
    await expect(setPassword(db, "viewer", "x".repeat(4097))).rejects.toThrow();
  } finally {
    await db.end();
    await fixture.drop();
  }
});
