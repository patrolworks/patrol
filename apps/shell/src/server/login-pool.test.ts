import { expect, test } from "bun:test";
import { SQL } from "bun";
import { testDatabase } from "../../../../contract/database/testing.ts";
import { createAuthRoutes } from "./auth-routes.ts";
import { openShellDb } from "./db.ts";

test("password hashing never holds a database connection, so a login flood cannot starve other requests", async () => {
  const fixture = await testDatabase();
  const seed = await openShellDb(fixture.url);
  await seed.end();
  const db = new SQL({ url: fixture.url, max: 2 });
  try {
    const auth = createAuthRoutes(db);
    const attempt = (name: string) =>
      auth.handle(
        new Request("http://x/auth/login", {
          method: "POST",
          body: JSON.stringify({ username: name, password: crypto.randomUUID() }),
        }),
        `10.0.0.${name.length}`,
      );
    const flood = Promise.all(Array.from({ length: 12 }, (_, i) => attempt(`ghost${i}`)));
    await Bun.sleep(5);
    const started = performance.now();
    await db`select 1`;
    const waited = performance.now() - started;
    await flood;
    expect(waited).toBeLessThan(60);
  } finally {
    await db.end();
    await fixture.drop();
  }
});
