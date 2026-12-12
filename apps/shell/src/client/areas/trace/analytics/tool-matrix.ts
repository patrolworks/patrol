/**
 * The tool × agent matrix: the same names and the same counts as the table above it. A cell with no call says so with
 * the dash and its reason, and a row adds up to exactly what the table says that tool was called.
 */
import type { ToolGroup } from "../api/types";
import { toolName } from "./tool-names";

export type MatrixCell = { agent: string; calls: number; errors: number };
export type MatrixRow = { tool: string; total: number; cells: Map<string, MatrixCell> };
export type ToolMatrix = { agents: string[]; rows: MatrixRow[] };

/** One row per tool (max `limit`), one column per agent, in the order the tools were ranked. */
export function toolMatrix(
  groups: readonly ToolGroup[],
  options: { tools?: readonly string[]; limit?: number; agentKey?: string; toolKey?: string } = {},
): ToolMatrix {
  const agentKey = options.agentKey ?? "patrol.harness";
  const toolKey = options.toolKey ?? "gen_ai.tool.name";
  const agents = [...new Set(groups.map((group) => group.key[agentKey] ?? "").filter((agent) => agent !== ""))].sort();
  const rows = new Map<string, MatrixRow>();
  for (const group of groups) {
    const tool = toolName(group.key[toolKey]);
    if (tool === "") continue;
    const agent = group.key[agentKey] ?? "";
    const row = rows.get(tool) ?? { tool, total: 0, cells: new Map<string, MatrixCell>() };
    const cell = row.cells.get(agent) ?? { agent, calls: 0, errors: 0 };
    cell.calls += group.calls;
    cell.errors += group.errors;
    row.cells.set(agent, cell);
    row.total += group.calls;
    rows.set(tool, row);
  }
  const wanted = options.tools;
  const ordered = wanted === undefined ? [...rows.values()] : wanted.flatMap((tool) => rows.get(tool) ?? []);
  return { agents, rows: ordered.slice(0, options.limit ?? ordered.length) };
}
