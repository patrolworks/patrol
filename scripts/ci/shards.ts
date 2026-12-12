#!/usr/bin/env bun
/**
 * The suite, split by Bun itself: `--shard=<n>/<total>` partitions the test files the repository's own `test` script
 * would run, so a repository of any layout is covered whole and no test falls outside the CI. Two shards, one job each,
 * on both architectures; the work that does not divide — the typecheck, the lint, the build, the secret scan — runs
 * once, in the second.
 *
 * `scripts/ci/shards.test.ts` holds the names below to the matrix of the workflow: a shard no job runs would be a suite
 * nobody runs.
 */
import { suiteTimeout, timeoutArgs } from "./suite.ts";

export const SHARDS = ["1", "2"] as const;

/** The arguments of one shard: the repository's timeout, and the partition Bun applies to every test it discovers. */
export function shardArgs(name: string, timeout: string | null = suiteTimeout()): string[] {
  const index = SHARDS.indexOf(name as (typeof SHARDS)[number]);
  if (index === -1) throw new Error(`'${name}' is not a shard (${SHARDS.join(", ")})`);
  return [...timeoutArgs(timeout), `--shard=${index + 1}/${SHARDS.length}`];
}

if (import.meta.main) {
  try {
    const child = Bun.spawn([process.execPath, "test", ...shardArgs(process.argv[2] ?? "")], {
      stdout: "inherit",
      stderr: "inherit",
      stdin: "inherit",
    });
    process.exit(await child.exited);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(2);
  }
}
