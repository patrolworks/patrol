import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { moduleStatus, readInstalled } from "./installed.ts";

test("reads installed metadata without retaining previous versions", () => {
  const home = mkdtempSync(join(tmpdir(), "shell-installed-"));
  try {
    expect(readInstalled(home, "omnipatrol")).toBeNull();
    mkdirSync(join(home, "installed"));
    writeFileSync(join(home, "installed/omnipatrol.json"), JSON.stringify({ sha: "123456789", previous: "previous" }));
    expect(readInstalled(home, "omnipatrol")).toEqual({ sha: "123456789" });
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("checks health, times out, and refreshes after five seconds", async () => {
  const home = mkdtempSync(join(tmpdir(), "shell-health-"));
  mkdirSync(join(home, "installed"));
  writeFileSync(join(home, "installed/omnipatrol.json"), JSON.stringify({ sha: "123456789" }));
  let now = 0;
  let status = 200;
  let calls = 0;
  const probe = async () => {
    calls++;
    return new Response(null, { status });
  };
  try {
    expect(
      await moduleStatus(home, "omnipatrol", "http://example.test", true, { now: () => now, fetch: probe }),
    ).toMatchObject({ installed: true, healthy: true, version: "1234567" });
    status = 500;
    now = 4999;
    expect(
      (await moduleStatus(home, "omnipatrol", "http://example.test", true, { now: () => now, fetch: probe })).healthy,
    ).toBe(true);
    expect(calls).toBe(1);
    now = 5000;
    expect(
      (await moduleStatus(home, "omnipatrol", "http://example.test", true, { now: () => now, fetch: probe })).healthy,
    ).toBe(false);
    now = 10000;
    const hang = async (_input: URL, init: RequestInit): Promise<Response> =>
      new Promise((_resolve, reject) => init.signal?.addEventListener("abort", () => reject(new Error("timeout"))));
    expect(
      (
        await moduleStatus(home, "omnipatrol", "http://example.test", true, {
          now: () => now,
          fetch: hang,
          timeoutMs: 5,
        })
      ).healthy,
    ).toBe(false);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
