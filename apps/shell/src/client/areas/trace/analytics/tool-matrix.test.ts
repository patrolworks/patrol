import { expect, test } from "bun:test";
import type { ToolGroup } from "../api/types";
import { toolMatrix } from "./tool-matrix";
import { toolRows } from "./tool-rows";

const group = (agent: string, tool: string, calls: number): ToolGroup =>
  ({
    key: { "patrol.harness": agent, "gen_ai.tool.name": tool },
    calls,
    errors: 0,
    executions: calls,
    p50DurationMs: 10,
    p95DurationMs: 10,
    avgDurationMs: 10,
    totalDurationMs: 10 * calls,
  }) as unknown as ToolGroup;

test("the matrix uses the same names and the same counts as the table", () => {
  const groups = [group("claude", "Bash", 50), group("codex", "shell", 28), group("pi", "bash", 28)];
  const table = toolRows(groups);
  const tableCalls = table[0]?.calls;
  if (tableCalls === undefined) throw new Error("the table has no row for bash");
  const matrix = toolMatrix(groups, { tools: table.map((row) => row.tool) });
  expect(matrix.rows).toHaveLength(1);
  const row = matrix.rows[0];
  if (row === undefined) throw new Error("the matrix has no row for bash");
  // The row of the matrix adds up to the calls of the table row: one tool, one count.
  expect(row.tool).toBe("bash");
  expect(row.total).toBe(tableCalls);
  expect([...row.cells.values()].reduce((sum, cell) => sum + cell.calls, 0)).toBe(tableCalls);
  // The agents are the columns, and one with no call for that tool is not a cell at all (the table shows the dash).
  expect(matrix.agents).toEqual(["claude", "codex", "pi"]);
  expect(row.cells.get("agy")).toBeUndefined();
});
