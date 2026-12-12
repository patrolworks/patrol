/**
 * A refused anonymous read: retried with a growing pause for the codes that mean "in a moment", and never for the one
 * that means "it is not there". What is asserted is the count, the pauses and the sentence a person reads at the end.
 */
import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gitRead, RETRY_DELAYS_MS, refusalOf, refusedMessage } from "./git-retry.ts";
import type { Exec } from "./machine.ts";

const refusal = (status: number) => ({
  code: 128,
  out: "",
  err: `fatal: unable to access: The requested URL returned error: ${status}`,
});

function fakeGit(answers: { code: number; out?: string; err?: string }[]) {
  const calls: string[][] = [];
  const pauses: number[] = [];
  let index = 0;
  const exec: Exec = async (argv) => {
    calls.push(argv);
    const answer = answers[Math.min(index, answers.length - 1)] ?? { code: 0, out: "" };
    index += 1;
    return { code: answer.code, out: answer.out ?? "", err: answer.err ?? "" };
  };
  const sleep = async (ms: number) => {
    pauses.push(ms);
  };
  return { exec, sleep, calls, pauses };
}

test("a refusal that lasts two attempts and then passes is a read that succeeded", async () => {
  const fake = fakeGit([refusal(403), refusal(403), { code: 0, out: "cloned" }]);
  const out = await gitRead({ exec: fake.exec, sleep: fake.sleep }, ["git", "clone", "x"], { env: {} });
  expect(out).toBe("cloned");
  expect(fake.calls).toHaveLength(3);
  // The pauses grow, and the last attempt has no pause after it.
  expect(fake.pauses).toEqual([RETRY_DELAYS_MS[0], RETRY_DELAYS_MS[1]]);
});

test("a refusal that never passes is named: anonymous, how many attempts, and the two causes", async () => {
  const fake = fakeGit([refusal(429)]);
  await expect(gitRead({ exec: fake.exec, sleep: fake.sleep }, ["git", "fetch"], { env: {} })).rejects.toThrow(
    "GitHub refused anonymous access (429) after 4 attempts: rate limit, or a private repository that needs the App",
  );
  expect(fake.calls).toHaveLength(4);
  expect(fake.pauses).toEqual([...RETRY_DELAYS_MS]);
});

test("a repository that is not there is answered at once: a 404 is not a moment", async () => {
  const fake = fakeGit([refusal(404)]);
  await expect(gitRead({ exec: fake.exec, sleep: fake.sleep }, ["git", "clone", "x"], { env: {} })).rejects.toThrow(
    "git failed",
  );
  expect(fake.calls).toHaveLength(1);
  expect(fake.pauses).toEqual([]);
  // And a 5xx, which does mean "in a moment", is retried like the refusals above.
  const server = fakeGit([refusal(503), { code: 0, out: "ok" }]);
  expect(await gitRead({ exec: server.exec, sleep: server.sleep }, ["git", "fetch"], { env: {} })).toBe("ok");
  expect(server.calls).toHaveLength(2);
});

test("the mirror of a failed attempt does not survive to the next one", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-git-retry-"));
  const fresh = join(dir, "module.git");
  try {
    // The first attempt leaves a half-written mirror behind, as an interrupted clone does.
    let attempt = 0;
    const exec: Exec = async () => {
      attempt += 1;
      if (attempt === 1) {
        mkdirSync(fresh, { recursive: true });
        return refusal(403);
      }
      const survived = (() => {
        try {
          mkdirSync(fresh, { recursive: false });
          return false;
        } catch {
          return true;
        }
      })();
      return survived
        ? { code: 1, out: "", err: "destination path already exists" }
        : { code: 0, out: "cloned", err: "" };
    };
    expect(await gitRead({ exec, sleep: async () => {} }, ["git", "clone", "x"], { env: {}, fresh })).toBe("cloned");
    expect(attempt).toBe(2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the refusals are read from git's own words, and a bare number is not one", () => {
  expect(refusalOf("error: The requested URL returned error: 403")).toBe("403");
  expect(refusalOf("HTTP 429")).toBe("429");
  expect(refusalOf("RPC failed; HTTP 502")).toBe("502");
  expect(refusalOf("fatal: repository not found")).toBeNull();
  // A path, a temp directory or a checksum can carry the same digits: none of them is a refusal, and waiting minutes for
  // one would be a retry of nothing.
  expect(refusalOf("fatal: destination path /tmp/runner/_temp/4030/module.git already exists")).toBeNull();
  expect(refusalOf("sha 8f4035c is not in main")).toBeNull();
  expect(refusalOf("error: 4030 files copied")).toBeNull();
  expect(refusedMessage("403", 4)).toContain("GitHub refused anonymous access (403) after 4 attempts");
});
