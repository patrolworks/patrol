import { expect, test } from "bun:test";
import { join } from "node:path";
import { testDatabase } from "../../../contract/database/testing.ts";
import { openShellDb } from "./server/db.ts";
import { createSession, getSession } from "./server/sessions.ts";
import { verifyLogin } from "./server/users.ts";

test("CLI reads a password from stdin, hides hashes, and disabling revokes sessions", async () => {
  const fixture = await testDatabase();
  const password = crypto.randomUUID();
  const run = async (args: string[], input = "") => {
    const argv = [
      process.execPath,
      "--preload",
      join(import.meta.dir, "cli-secrets.fixture.ts"),
      join(import.meta.dir, "cli.ts"),
      "user",
      ...args,
    ];
    expect(argv).not.toContain(password);
    expect(argv).not.toContain(fixture.url);
    const proc = Bun.spawn(argv, {
      env: { ...process.env, TEST_DATABASE_URL: fixture.url },
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    proc.stdin.write(input);
    proc.stdin.end();
    const [status, out, err] = await Promise.all([
      proc.exited,
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
    ]);
    expect(out + err).not.toContain(password);
    expect(out + err).not.toContain(fixture.url);
    return { status, out, err };
  };
  try {
    expect((await run(["add", "viewer", "viewer"], `${password}\n`)).status).toBe(0);
    const listing = await run(["list"]);
    expect(listing.out).toContain("viewer");
    expect(listing.out).not.toContain("argon2");
    const db = await openShellDb(fixture.url);
    const user = await verifyLogin(db, "viewer", password);
    if (!user) throw new Error("user missing");
    const session = await createSession(db, user.id, 100);
    await db.end();
    expect((await run(["disable", "viewer"])).status).toBe(0);
    const verify = await openShellDb(fixture.url);
    expect(await getSession(verify, session.id, 100)).toBeNull();
    await verify.end();
  } finally {
    await fixture.drop();
  }
});
