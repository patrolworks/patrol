import { expect, test } from "bun:test";
import { testDatabase } from "../../../../contract/database/testing.ts";
import { openShellDb } from "./db.ts";
import { clearFailures, isBlocked, recordFailure } from "./throttle.ts";

test("five failures block only the matching user and IP until the window expires", async () => {
  const fixture = await testDatabase();
  const db = await openShellDb(fixture.url);
  try {
    for (let n = 0; n < 4; n++) expect((await recordFailure(db, "user", "client-a", 100 + n)).blocked).toBe(false);
    expect(await recordFailure(db, "user", "client-a", 104)).toEqual({ blocked: true, retryAfter: 896 });
    expect((await isBlocked(db, "other", "client-a", 104)).blocked).toBe(false);
    expect((await isBlocked(db, "user", "client-b", 104)).blocked).toBe(false);
    expect((await isBlocked(db, "user", "client-a", 999)).retryAfter).toBe(1);
    expect((await isBlocked(db, "user", "client-a", 1000)).blocked).toBe(false);
    expect(await recordFailure(db, "user", "client-a", 1000)).toEqual({ blocked: true, retryAfter: 1 });
    for (let n = 0; n < 5; n++) await recordFailure(db, "user", "client-b", 2000 + n);
    await clearFailures(db, "user", "client-b");
    expect((await isBlocked(db, "user", "client-b", 2005)).blocked).toBe(false);
  } finally {
    await db.end();
    await fixture.drop();
  }
});
