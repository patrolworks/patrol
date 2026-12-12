/**
 * The only way a lane skips the suite: a release lane, on GitHub Actions, carrying the tree a check job of the same run
 * proved. Every other shape runs it — a skip that cannot be justified is a false green.
 */
import { expect, test } from "bun:test";
import { checkProven, provenClaim } from "./check-proven.ts";
import type { Exec } from "./machine.ts";

const TREE = "a".repeat(40);
const env = (over: Record<string, string | undefined> = {}) => ({
  GITHUB_ACTIONS: "true",
  PATROL_LINUX_RELEASE: "1",
  PATROL_CHECK_PROVEN_TREE: TREE,
  ...over,
});
const git =
  (tree: string | null): Exec =>
  async () => ({
    code: tree === null ? 1 : 0,
    out: tree === null ? "" : `${tree}\n`,
    err: "",
  });

test("a release lane carrying the proven tree skips the check", async () => {
  expect(await checkProven(git(TREE), "/release", env())).toBe(true);
  expect(provenClaim(env())).toEqual({ claimed: true, tree: TREE });
});

test("another tree is not a proof, and the check runs", async () => {
  expect(await checkProven(git("b".repeat(40)), "/release", env())).toBe(false);
  // A claim whose checkout cannot say what tree it carries is not verified, so it is not a claim.
  expect(await checkProven(git(""), "/release", env())).toBe(false);
  expect(await checkProven(git(null), "/release", env())).toBe(false);
  // A git that throws is the same answer.
  expect(
    await checkProven(
      async () => {
        throw new Error("cannot inspect");
      },
      "/release",
      env(),
    ),
  ).toBe(false);
});

test("without GitHub Actions, without the release flag, or with an empty variable, the check runs", async () => {
  for (const over of [
    { GITHUB_ACTIONS: undefined },
    { GITHUB_ACTIONS: "false" },
    { PATROL_LINUX_RELEASE: undefined },
    { PATROL_LINUX_RELEASE: "0" },
    { PATROL_CHECK_PROVEN_TREE: "" },
    { PATROL_CHECK_PROVEN_TREE: "  " },
  ]) {
    expect([over, provenClaim(env(over))]).toEqual([over, { claimed: false }]);
    expect([over, await checkProven(git(TREE), "/release", env(over))]).toEqual([over, false]);
  }
});
