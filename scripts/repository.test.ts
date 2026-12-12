import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const text = readFileSync(resolve(import.meta.dir, "../.github/workflows/ci.yml"), "utf8");

test("test_it_runs_where_the_patrol_needs_it", () => {
  expect(text).toContain("pull_request:");
  expect(text).toContain('branches: [main, "patrol/cand/**"]');
});

test("test_it_can_only_read", () => {
  expect(text).toContain("permissions:\n  contents: read\n");
  expect(text).not.toContain("write");
  expect(text).not.toContain("secrets.");
});

test("test_it_has_the_required_jobs", () => {
  // One suite, split by directory and run on both architectures; the work that does not divide is in the second shard.
  expect([...text.matchAll(/^ {2}([a-z-]+):\n {4}(?:name|runs-on):/gm)].map((match) => match[1])).toEqual([
    "test",
    "hostile-host",
  ]);
  expect(text).toContain("shard: [1, 2]");
  expect(text).toContain("os: [ubuntu-24.04, ubuntu-24.04-arm]");
  expect(text).toContain("bun scripts/ci/shards.ts ${{ matrix.shard }}");
});

test("test_every_action_is_pinned_to_a_commit", () => {
  const used = [...text.matchAll(/uses:\s*(\S+)/g)].map((match) => match[1]!);
  expect(used.length).toBeGreaterThan(0);
  for (const action of used) expect(action).toMatch(/@[0-9a-f]{40}$/);
});
