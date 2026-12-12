/**
 * One row per tool, whatever the harness called it. When the same tool has calls with and without a duration, the row
 * takes its latencies and its accumulated time from the measured calls only, and says how many of the calls those are.
 */
import type { ToolGroup } from "../api/types";
import { toolName } from "./tool-names";

export type ToolRow = {
  id: string;
  tool: string;
  /** The agents that used it, in the order they appeared. */
  agents: string[];
  calls: number;
  measuredCalls: number;
  errors: number;
  executions: number;
  callsPerExec: number | null;
  errorRate: number | null;
  p50Ms: number | null;
  p95Ms: number | null;
  totalMs: number | null;
  avgMs: number | null;
};

const measured = (group: ToolGroup): boolean => group.p50DurationMs !== null && group.totalDurationMs > 0;

export function toolRows(
  groups: readonly ToolGroup[],
  options: { agentKey?: string; toolKey?: string } = {},
): ToolRow[] {
  const agentKey = options.agentKey ?? "patrol.harness";
  const toolKey = options.toolKey ?? "gen_ai.tool.name";
  const rows = new Map<string, ToolRow & { measuredTotals: number }>();
  for (const group of groups) {
    const name = toolName(group.key[toolKey]);
    if (name === "") continue;
    const agent = group.key[agentKey] ?? "";
    const row = rows.get(name) ?? {
      id: name,
      tool: name,
      agents: [],
      calls: 0,
      measuredCalls: 0,
      errors: 0,
      executions: 0,
      callsPerExec: null,
      errorRate: null,
      p50Ms: null,
      p95Ms: null,
      totalMs: null,
      avgMs: null,
      measuredTotals: 0,
    };
    if (agent !== "" && !row.agents.includes(agent)) row.agents.push(agent);
    row.calls += group.calls;
    row.errors += group.errors;
    row.executions += group.executions;
    if (measured(group)) {
      row.measuredCalls += group.calls;
      row.measuredTotals += group.totalDurationMs;
      // The slowest measured group is the honest reading of a merged row: a percentile of percentiles is not one.
      row.p50Ms = Math.max(row.p50Ms ?? 0, group.p50DurationMs ?? 0);
      row.p95Ms = Math.max(row.p95Ms ?? 0, group.p95DurationMs ?? 0);
    }
    rows.set(name, row);
  }
  return [...rows.values()].map((row) => ({
    ...row,
    totalMs: row.measuredCalls > 0 ? row.measuredTotals : null,
    avgMs: row.measuredCalls > 0 ? row.measuredTotals / row.measuredCalls : null,
    callsPerExec: row.executions > 0 ? row.calls / row.executions : null,
    errorRate: row.calls > 0 ? row.errors / row.calls : null,
  }));
}

/** "measured 28 of 87", or nothing when every call of the row was measured. */
export function measuredNote(row: Pick<ToolRow, "measuredCalls" | "calls">): string | null {
  if (row.measuredCalls === 0 || row.measuredCalls >= row.calls) return null;
  return `${row.measuredCalls} of ${row.calls}`;
}
