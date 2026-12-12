import type { CompareGroup, ToolGroup, TrendSeries } from "../api/types";
import type { T } from "../i18n";
import { formatPercent, groupLabel } from "./format";
import { computeGroupKpis } from "./kpis";

export type AlertItem = {
  severity: "warn" | "error" | "info";
  title: string;
  detail: string;
};

/**
 * Deterministic operational signals computed strictly from observed telemetry (no LLM calls).
 */
export function deriveAlerts(
  input: {
    groups: readonly CompareGroup[];
    tools: readonly ToolGroup[];
    trends: readonly TrendSeries[];
  },
  tr: T,
): AlertItem[] {
  const alerts: AlertItem[] = [];

  const totalUnpriced = input.groups.reduce((sum, g) => sum + g.unpriced, 0);
  if (totalUnpriced > 0) {
    alerts.push({
      severity: "info",
      title: tr("trace.alerts.unpriced.title", { count: totalUnpriced }),
      detail: tr("trace.alerts.unpriced.detail"),
    });
  }

  for (const g of input.groups) {
    const kpi = computeGroupKpis(g);
    const label = groupLabel(g.key);
    if (g.executions >= 3 && kpi.failureRate !== null && kpi.failureRate >= 0.25) {
      alerts.push({
        severity: "error",
        title: tr("trace.alerts.failures.title", { group: label }),
        detail: tr("trace.alerts.failures.detail", {
          failures: g.failures,
          executions: g.executions,
          rate: formatPercent(kpi.failureRate),
        }),
      });
    }
  }

  for (const tool of input.tools) {
    if (tool.calls >= 5 && tool.errors / tool.calls >= 0.2) {
      alerts.push({
        severity: "warn",
        title: tr("trace.alerts.unstable.title", { group: groupLabel(tool.key) }),
        detail: tr("trace.alerts.unstable.detail", {
          errors: tool.errors,
          calls: tool.calls,
          rate: formatPercent(tool.errors / tool.calls),
        }),
      });
    }
  }

  for (const s of input.trends) {
    const scored = s.points.filter((p) => p.avgScore !== null && p.scoreCount > 0);
    if (scored.length >= 2) {
      const prev = scored.at(-2)?.avgScore as number;
      const curr = scored.at(-1)?.avgScore as number;
      if (prev - curr >= 0.15) {
        alerts.push({
          severity: "warn",
          title: tr("trace.alerts.drop.title", { group: groupLabel(s.key) }),
          detail: tr("trace.alerts.drop.detail", {
            prev: prev.toFixed(2),
            curr: curr.toFixed(2),
          }),
        });
      }
    }
  }

  return alerts.slice(0, 8);
}
