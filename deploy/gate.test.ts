import { expect, test } from "bun:test";
import { type GateApi, gate } from "./gate.ts";

const A = "a".repeat(40);
const HEAD = "b".repeat(40);

function api(change: Partial<{ merged_by: string | null; merge: string; checks: [string, string][] }> = {}): GateApi {
  const {
    merged_by = "Alice",
    merge = A,
    checks = [
      ["test", "success"],
      ["lint", "success"],
    ],
  } = change;
  return {
    pullsOf: async () => [{ number: 7, merge_commit_sha: merge, head_sha: HEAD }],
    mergedBy: async () => merged_by,
    checksOf: async (sha) =>
      sha === HEAD ? (checks as [string, string][]).map(([name, conclusion]) => ({ name, conclusion })) : [],
  };
}

const run = (a: GateApi) => gate([A], a, ["alice"], ["test", "lint"]);

test("a pull request an operator merged, with its checks green, passes", async () => {
  expect(await run(api())).toBeNull();
});

test("a commit that no merged pull request produced is refused", async () => {
  expect(await run(api({ merge: "c".repeat(40) }))).toContain("did not come from a merged pull request");
  expect(await run(api({ merged_by: null }))).toContain("did not come from a merged pull request");
});

test("a merge by someone who is not an operator is refused", async () => {
  expect(await run(api({ merged_by: "mallory" }))).toContain("merged by mallory");
});

test("a required check that is missing or not green is refused", async () => {
  expect(await run(api({ checks: [["test", "success"]] }))).toContain("lint");
  expect(
    await run(
      api({
        checks: [
          ["test", "success"],
          ["lint", "success"],
          ["lint", "failure"],
        ],
      }),
    ),
  ).toContain("lint");
});
