import { expect, test } from "bun:test";
import type { ToolGroup } from "../api/types";
import { measuredNote, toolRows } from "./tool-rows";

const group = (agent: string, tool: string, calls: number, total: number | null): ToolGroup =>
  ({
    key: { "patrol.harness": agent, "gen_ai.tool.name": tool },
    calls,
    errors: 0,
    executions: calls,
    avgDurationMs: total,
    p50DurationMs: total,
    p95DurationMs: total,
    totalDurationMs: total ?? 0,
  }) as unknown as ToolGroup;

test("a row that merges measured and unmeasured calls reads only the measured ones", () => {
  const rows = toolRows([group("claude", "Bash", 4, 400), group("codex", "shell", 3, null)]);
  expect(rows).toHaveLength(1);
  const row = rows[0];
  // Both calls are the same tool; the row knows how many of the calls carry a duration.
  expect([row?.tool, row?.calls, row?.measuredCalls]).toEqual(["bash", 7, 4]);
  // The latencies and the accumulated time come from the measured calls only, never from a zero.
  expect([row?.totalMs, row?.p50Ms, row?.p95Ms]).toEqual([400, 400, 400]);
  expect(measuredNote(row as { measuredCalls: number; calls: number })).toBe("4 of 7");
  // Every call measured: no note at all.
  expect(measuredNote({ measuredCalls: 7, calls: 7 })).toBeNull();
});

test("aliases that are the same tool become one row with every agent that used it", () => {
  const rows = toolRows([group("claude", "Read", 2, 100), group("codex", "read_file", 3, 60)]);
  expect(rows).toHaveLength(1);
  expect(rows[0]?.agents).toEqual(["claude", "codex"]);
  expect([rows[0]?.calls, rows[0]?.measuredCalls, rows[0]?.totalMs]).toEqual([5, 5, 160]);
});
