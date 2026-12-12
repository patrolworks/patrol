import { expect, test } from "bun:test";
import type { CompareGroup } from "../api/types";
import { arenaRows } from "./arena-rows";

const group = (key: Record<string, string | null>, executions: number): CompareGroup =>
  ({
    key,
    executions,
    failures: 0,
    inputTokens: 0,
    outputTokens: 0,
    cacheReadTokens: 0,
    cacheWriteTokens: 0,
    cacheWrite1hTokens: 0,
    reasoningTokens: 0,
    costUsd: null,
    p50DurationMs: 0,
    p95DurationMs: 0,
    totalDurationMs: 0,
    toolsPerExec: 0,
    scores: [],
  }) as unknown as CompareGroup;

test("grouped by agent, one row per agent, whatever models it ran", () => {
  const rows = arenaRows([group({ "patrol.harness": "pi" }, 3)]);
  expect(rows.map((row) => row.fields)).toEqual([["pi"]]);
});

test("grouped by model, the row without a model says so instead of looking like a second agent", () => {
  const rows = arenaRows([
    group({ "patrol.harness": "pi", "gen_ai.response.model": "deepseek-v4.1-flash" }, 3),
    group({ "patrol.harness": "pi", "gen_ai.response.model": null }, 1),
  ]);
  expect(rows.map((row) => row.fields)).toEqual([
    ["pi", "deepseek-v4.1-flash"],
    ["pi", "model not recorded"],
  ]);
  // The two labels are different, so nobody reads them as the same agent twice.
  expect(rows[0]?.label).not.toBe(rows[1]?.label);
});
