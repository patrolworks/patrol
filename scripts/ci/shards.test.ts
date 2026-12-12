/**
 * The shards, held to the workflow that runs them: every shard named here is one the matrix asks for, a name outside the
 * list is refused, and the partition is Bun's own over the suite the repository's `test` script defines — so a test can
 * never fall outside the CI, whatever the repository's layout is.
 */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { SHARDS, shardArgs } from "./shards.ts";

const ci = readFileSync(join(import.meta.dir, "../../.github/workflows/ci.yml"), "utf8");

test("the shard is a partition of the whole suite, with the repository's own timeout", () => {
  expect(shardArgs("1", "30000")).toEqual(["--timeout", "30000", "--shard=1/2"]);
  expect(shardArgs("2", "30000")).toEqual(["--timeout", "30000", "--shard=2/2"]);
  expect(shardArgs("1", null)).toEqual(["--shard=1/2"]);
  expect(() => shardArgs("3", "30000")).toThrow("is not a shard");
  expect(SHARDS.length).toBe(2);
});

test("the workflow runs each shard by name, and the work that does not divide stays in the second", () => {
  expect(ci).toContain("shard: [1, 2]");
  expect(ci).toContain("os: [ubuntu-24.04, ubuntu-24.04-arm]");
  expect(ci).toContain("bun scripts/ci/shards.ts ${{ matrix.shard }}");
  const matrix = /shard: \[([^\]]+)\]/.exec(ci)?.[1] ?? "";
  expect(
    matrix
      .split(",")
      .map((entry) => entry.trim())
      .sort(),
  ).toEqual([...SHARDS]);
  for (const script of ["bun run typecheck", "bun run lint", "bun run build", "bun run check:secrets"])
    expect(ci).toContain(script);
  const afterSuite = ci.slice(ci.indexOf("bun scripts/ci/shards.ts"));
  for (const script of ["bun run typecheck", "bun run lint", "bun run build", "bun run check:secrets"])
    expect(afterSuite).toContain(script);
});
