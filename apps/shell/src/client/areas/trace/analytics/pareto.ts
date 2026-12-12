import type { CompareGroup } from "../api/types";
import { groupLabel } from "./format";
import { computeGroupKpis } from "./kpis";

export type ParetoPoint = {
  id: string;
  label: string;
  x: number;
  y: number;
  executions: number;
  unpriced: number;
  onFrontier: boolean;
};

/**
 * Computes Pareto-optimal points minimizing `x` (avgCostUsd or p95DurationMs) and maximizing `y` (winRate or avgTotalScore).
 * Candidates missing either coordinate are excluded rather than plotted at 0.
 */
export function computePareto(
  groups: readonly CompareGroup[],
  xMetric: "avgCostUsd" | "p95DurationMs",
  yMetric: "winRate" | "avgTotalScore",
): ParetoPoint[] {
  const candidates: ParetoPoint[] = [];
  for (const g of groups) {
    const kpi = computeGroupKpis(g);
    const x = xMetric === "avgCostUsd" ? kpi.avgCostUsd : kpi.p95DurationMs;
    const y = yMetric === "winRate" ? kpi.winRate : kpi.avgTotalScore;
    if (x === null || y === null || !Number.isFinite(x) || !Number.isFinite(y)) {
      continue;
    }
    candidates.push({
      id: JSON.stringify(g.key),
      label: groupLabel(g.key),
      x,
      y,
      executions: g.executions,
      unpriced: g.unpriced,
      onFrontier: false,
    });
  }

  // Sort by ascending x, descending y; keep strictly increasing y envelope.
  candidates.sort((a, b) => (a.x !== b.x ? a.x - b.x : b.y - a.y));
  let bestY = Number.NEGATIVE_INFINITY;
  for (const point of candidates) {
    if (point.y > bestY) {
      point.onFrontier = true;
      bestY = point.y;
    }
  }
  return candidates;
}
