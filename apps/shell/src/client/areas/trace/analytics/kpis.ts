import type { CompareGroup, ScoreSummary } from "../api/types";
import { toNumber } from "./format";

export type GroupKpis = {
  executions: number;
  failures: number;
  failureRate: number | null;
  inputTokens: number | null;
  outputTokens: number | null;
  cacheReadTokens: number | null;
  cacheWriteTokens: number | null;
  reasoningTokens: number | null;
  cacheHitRate: number | null;
  reasoningShare: number | null;
  costUsd: number | null;
  avgCostUsd: number | null;
  reportedCostUsd: number | null;
  unpriced: number;
  avgDurationMs: number | null;
  p50DurationMs: number | null;
  p95DurationMs: number | null;
  avgQueueMs: number | null;
  toolCalls: number;
  toolsPerExec: number | null;
  winRate: number | null;
  winCount: number;
  eligibilityRate: number | null;
  costPerWin: number | null;
  avgTotalScore: number | null;
};

function weightedSuffixScore(
  scores: readonly ScoreSummary[],
  suffix: string,
): { rate: number | null; wins: number; count: number } {
  let totalWeight = 0;
  let totalCount = 0;
  for (const s of scores) {
    if (s.avg === null || s.count <= 0) continue;
    if (s.name === suffix.slice(1) || s.name.endsWith(suffix)) {
      totalWeight += s.avg * s.count;
      totalCount += s.count;
    }
  }
  if (totalCount === 0) return { rate: null, wins: 0, count: 0 };
  return {
    rate: totalWeight / totalCount,
    wins: totalWeight,
    count: totalCount,
  };
}

export function computeGroupKpis(g: CompareGroup): GroupKpis {
  const inputTokens = toNumber(g.inputTokens);
  const outputTokens = toNumber(g.outputTokens);
  const cacheReadTokens = toNumber(g.cacheReadTokens);
  const cacheWriteTokens = toNumber(g.cacheWriteTokens);
  const reasoningTokens = toNumber(g.reasoningTokens);

  const cacheHitRate =
    inputTokens !== null && inputTokens > 0 && cacheReadTokens !== null
      ? Math.min(1, Math.max(0, cacheReadTokens / inputTokens))
      : null;

  const reasoningShare =
    outputTokens !== null && outputTokens > 0 && reasoningTokens !== null
      ? Math.min(1, Math.max(0, reasoningTokens / outputTokens))
      : null;

  const win = weightedSuffixScore(g.scores, ".winner");
  const eligible = weightedSuffixScore(g.scores, ".eligible");
  const total = weightedSuffixScore(g.scores, ".total");

  const costPerWin = g.costUsd !== null && win.wins > 0 ? g.costUsd / win.wins : null;

  return {
    executions: g.executions,
    failures: g.failures,
    failureRate: g.executions > 0 ? g.failures / g.executions : null,
    inputTokens,
    outputTokens,
    cacheReadTokens,
    cacheWriteTokens,
    reasoningTokens,
    cacheHitRate,
    reasoningShare,
    costUsd: g.costUsd,
    avgCostUsd: g.avgCostUsd,
    reportedCostUsd: g.reportedCostUsd,
    unpriced: g.unpriced,
    avgDurationMs: g.avgDurationMs,
    p50DurationMs: g.p50DurationMs,
    p95DurationMs: g.p95DurationMs,
    avgQueueMs: g.avgQueueMs,
    toolCalls: g.toolCalls,
    toolsPerExec: g.executions > 0 ? g.toolCalls / g.executions : null,
    winRate: win.rate,
    winCount: win.count,
    eligibilityRate: eligible.rate,
    costPerWin,
    avgTotalScore: total.rate,
  };
}

export function summarizeGroups(groups: readonly CompareGroup[]): GroupKpis {
  let executions = 0;
  let failures = 0;
  let inputSum = 0;
  let hasInput = false;
  let outputSum = 0;
  let hasOutput = false;
  let cacheReadSum = 0;
  let hasCacheRead = false;
  let cacheWriteSum = 0;
  let hasCacheWrite = false;
  let reasoningSum = 0;
  let hasReasoning = false;
  let costSum = 0;
  let hasCost = false;
  let reportedCostSum = 0;
  let hasReportedCost = false;
  let unpriced = 0;
  let toolCalls = 0;
  let durationWeighted = 0;
  let durationWeight = 0;
  let queueWeighted = 0;
  let queueWeight = 0;
  let maxP95: number | null = null;
  let maxP50: number | null = null;
  const scoreMap = new Map<string, { weighted: number; count: number }>();

  for (const g of groups) {
    executions += g.executions;
    failures += g.failures;
    unpriced += g.unpriced;
    toolCalls += g.toolCalls;
    const inp = toNumber(g.inputTokens);
    if (inp !== null) {
      inputSum += inp;
      hasInput = true;
    }
    const out = toNumber(g.outputTokens);
    if (out !== null) {
      outputSum += out;
      hasOutput = true;
    }
    const cr = toNumber(g.cacheReadTokens);
    if (cr !== null) {
      cacheReadSum += cr;
      hasCacheRead = true;
    }
    const cw = toNumber(g.cacheWriteTokens);
    if (cw !== null) {
      cacheWriteSum += cw;
      hasCacheWrite = true;
    }
    const rs = toNumber(g.reasoningTokens);
    if (rs !== null) {
      reasoningSum += rs;
      hasReasoning = true;
    }
    if (g.costUsd !== null) {
      costSum += g.costUsd;
      hasCost = true;
    }
    if (g.reportedCostUsd !== null) {
      reportedCostSum += g.reportedCostUsd;
      hasReportedCost = true;
    }
    if (g.avgDurationMs !== null && g.executions > 0) {
      durationWeighted += g.avgDurationMs * g.executions;
      durationWeight += g.executions;
    }
    if (g.avgQueueMs !== null && g.executions > 0) {
      queueWeighted += g.avgQueueMs * g.executions;
      queueWeight += g.executions;
    }
    if (g.p95DurationMs !== null) {
      maxP95 = maxP95 === null ? g.p95DurationMs : Math.max(maxP95, g.p95DurationMs);
    }
    if (g.p50DurationMs !== null) {
      maxP50 = maxP50 === null ? g.p50DurationMs : Math.max(maxP50, g.p50DurationMs);
    }
    for (const s of g.scores) {
      if (s.avg === null || s.count <= 0) continue;
      const prev = scoreMap.get(s.name) ?? { weighted: 0, count: 0 };
      prev.weighted += s.avg * s.count;
      prev.count += s.count;
      scoreMap.set(s.name, prev);
    }
  }

  const synthetic: CompareGroup = {
    key: {},
    executions,
    failures,
    inputTokens: hasInput ? inputSum : null,
    outputTokens: hasOutput ? outputSum : null,
    cacheReadTokens: hasCacheRead ? cacheReadSum : null,
    cacheWriteTokens: hasCacheWrite ? cacheWriteSum : null,
    cacheWrite1hTokens: null,
    reasoningTokens: hasReasoning ? reasoningSum : null,
    costUsd: hasCost ? costSum : null,
    avgCostUsd: hasCost && executions > unpriced ? costSum / (executions - unpriced) : null,
    reportedCostUsd: hasReportedCost ? reportedCostSum : null,
    unpriced,
    avgDurationMs: durationWeight > 0 ? durationWeighted / durationWeight : null,
    p50DurationMs: maxP50,
    p95DurationMs: maxP95,
    avgQueueMs: queueWeight > 0 ? queueWeighted / queueWeight : null,
    toolCalls,
    scores: [...scoreMap.entries()].map(([name, v]) => ({
      name,
      avg: v.weighted / v.count,
      count: v.count,
    })),
  };
  return computeGroupKpis(synthetic);
}
