import type { CompareGroup } from "../api/types";
import { type GroupKpis, summarizeGroups } from "./kpis";

export type ArmComparison = {
  a: GroupKpis;
  b: GroupKpis;
  smallSampleWarning: boolean;
  deltaWinRate: number | null;
  deltaEligibility: number | null;
  deltaTotalScore: number | null;
  tokenRatioBoverA: number | null;
  deltaCostPerWin: number | null;
  deltaP95DurationMs: number | null;
  deltaToolsPerExec: number | null;
};

const diff = (b: number | null, a: number | null): number | null => (b !== null && a !== null ? b - a : null);

function totalTokens(k: GroupKpis): number | null {
  if (k.inputTokens === null && k.outputTokens === null) return null;
  return (k.inputTokens ?? 0) + (k.outputTokens ?? 0);
}

/** Computes side-by-side A/B deltas without inventing zeroes for missing data. */
export function compareArms(groupsA: readonly CompareGroup[], groupsB: readonly CompareGroup[]): ArmComparison {
  const a = summarizeGroups(groupsA);
  const b = summarizeGroups(groupsB);
  const tokA = totalTokens(a);
  const tokB = totalTokens(b);

  return {
    a,
    b,
    smallSampleWarning: a.executions < 10 || b.executions < 10,
    deltaWinRate: diff(b.winRate, a.winRate),
    deltaEligibility: diff(b.eligibilityRate, a.eligibilityRate),
    deltaTotalScore: diff(b.avgTotalScore, a.avgTotalScore),
    tokenRatioBoverA: tokA !== null && tokA > 0 && tokB !== null ? tokB / tokA : null,
    deltaCostPerWin: diff(b.costPerWin, a.costPerWin),
    deltaP95DurationMs: diff(b.p95DurationMs, a.p95DurationMs),
    deltaToolsPerExec: diff(b.toolsPerExec, a.toolsPerExec),
  };
}
