import { useEffect, useMemo, useState } from "react";
import { Fields } from "../../../fields.tsx";
import { deriveAlerts } from "../analytics/alerts";
import { dailyBars, daysBetween, latestTime } from "../analytics/daily";
import {
  formatCompactTokens,
  formatDecimal,
  formatDurationMs,
  formatInt,
  formatPercent,
  formatScore,
  formatUsd,
  groupLabel,
} from "../analytics/format";
import { isSmallBase, share, shareText } from "../analytics/honesty";
import { computeGroupKpis, summarizeGroups } from "../analytics/kpis";
import { computePareto } from "../analytics/pareto";
import { rubricName } from "../analytics/rubric-names";
import { ApiError } from "../api/client";
import { buildFilterMap, windowBounds } from "../api/filters";
import { fetchCompare, fetchTools, fetchTrends } from "../api/queries";
import type { CompareGroup, FacetsResponse, ToolGroup, TrendSeries } from "../api/types";
import { ParetoScatter } from "../charts/ParetoScatter";
import { StackedDays } from "../charts/StackedDays";
import { TokenBar } from "../charts/TokenBar";
import { EmptyState } from "../components/EmptyState";
import { StatCard } from "../components/StatCard";
import type { GlobalFilters } from "../components/TopBar";
import { useT } from "../i18n/index";

type TrendMetric = "costUsd" | "executions" | "failures" | "avgScore" | "p95DurationMs";

export function OverviewPage(props: {
  filters: GlobalFilters;
  facets: FacetsResponse | null;
  refreshTick: number;
  onUnauthorized: () => void;
  onLoadingChange: (loading: boolean) => void;
}) {
  const { t, format } = useT();
  const [groups, setGroups] = useState<CompareGroup[]>([]);
  const [trends, setTrends] = useState<TrendSeries[]>([]);
  const [tools, setTools] = useState<ToolGroup[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [trendMetric, setTrendMetric] = useState<TrendMetric>("costUsd");
  const [trendGroupBy, setTrendGroupBy] = useState<string>("patrol.harness");
  const [scoreName, setScoreName] = useState<string>("");
  const [paretoX, setParetoX] = useState<"avgCostUsd" | "p95DurationMs">("avgCostUsd");

  const preferredScore = useMemo(() => {
    if (scoreName) return scoreName;
    const names = props.facets?.evaluationNames ?? [];
    return names.find((n) => n.endsWith(".winner")) ?? names.find((n) => n.endsWith(".total")) ?? names[0] ?? "";
  }, [scoreName, props.facets]);

  const { onLoadingChange, onUnauthorized } = props;

  useEffect(() => {
    if (props.filters.scopes.length === 0 || props.refreshTick < 0) return;
    const controller = new AbortController();
    const bounds = windowBounds(props.filters.window);
    const filterMap = buildFilterMap(props.filters);

    onLoadingChange(true);
    setError(null);
    Promise.all([
      fetchCompare(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          groupBy: ["patrol.harness", "gen_ai.response.model"],
          filters: filterMap,
        },
        controller.signal,
      ),
      fetchTrends(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          interval: bounds.interval,
          groupBy: trendGroupBy ? [trendGroupBy] : [],
          filters: filterMap,
          ...(preferredScore ? { scoreName: preferredScore } : {}),
        },
        controller.signal,
      ),
      fetchTools(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          groupBy: ["gen_ai.tool.name"],
          filters: filterMap,
        },
        controller.signal,
      ),
    ])
      .then(([cmp, tr, tl]) => {
        setGroups(cmp.groups);
        setTrends(tr.series);
        setTools(tl.groups);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : t("trace.overview.loadFailed"));
      })
      .finally(() => {
        if (!controller.signal.aborted) onLoadingChange(false);
      });

    return () => controller.abort();
  }, [props.filters, props.refreshTick, trendGroupBy, preferredScore, onLoadingChange, onUnauthorized, t]);

  const summary = useMemo(() => summarizeGroups(groups), [groups]);
  const alerts = useMemo(() => deriveAlerts({ groups, tools, trends }, t), [groups, tools, trends, t]);
  const pareto = useMemo(() => computePareto(groups, paretoX, "winRate"), [groups, paretoX]);

  const chartSeries = useMemo(
    () =>
      trends.map((s) => ({
        id: JSON.stringify(s.key),
        label: groupLabel(s.key),
        points: s.points.map((pt) => ({
          time: pt.time,
          value: pt[trendMetric],
        })),
      })),
    [trends, trendMetric],
  );

  const bounds = useMemo(() => windowBounds(props.filters.window), [props.filters.window]);
  const days = useMemo(() => daysBetween(bounds.since, bounds.until), [bounds]);
  // "Data through" is the most recent point the answer itself carries.
  const freshness = useMemo(() => latestTime(chartSeries), [chartSeries]);

  const formatMetric = (v: number) => {
    if (trendMetric === "costUsd") return formatUsd(v);
    if (trendMetric === "p95DurationMs") return formatDurationMs(v);
    if (trendMetric === "avgScore") return formatScore(v);
    return formatInt(v);
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title" title={t("trace.overview.subtitle")}>
            {t("trace.overview.title")}
          </h1>
        </div>
      </div>

      {error && (
        <div className="alert-banner error" role="alert">
          {t("trace.overview.refreshFailed", { error })}
        </div>
      )}

      <div className="kpi-grid kpi-main">
        <StatCard
          label={t("trace.overview.cost")}
          value={formatUsd(summary.costUsd)}
          {...(summary.unpriced > 0 ? { badge: { text: t("trace.overview.partial") } } : {})}
          sub={t("trace.overview.costPerWinSub", {
            value: formatUsd(summary.costPerWin),
          })}
          explain={
            summary.unpriced > 0
              ? t("trace.overview.unpricedExplain", { count: summary.unpriced })
              : t("trace.overview.costExplain")
          }
        />
        <StatCard
          label={t("trace.overview.failed")}
          value={shareText(share(summary.failures, summary.executions), formatPercent)}
          {...(isSmallBase(share(summary.failures, summary.executions))
            ? {}
            : { badge: { text: t("trace.overview.failedBadge"), tone: "error" as const } })}
          sub={
            <a className="stat-action" href="/trace/sessions?errors=1">
              {t("trace.overview.seeFailed")}
            </a>
          }
          explain={t("trace.overview.failedExplain")}
        />
        <StatCard
          label={t("trace.overview.p95")}
          value={formatDurationMs(summary.p95DurationMs)}
          sub={
            <Fields
              items={[
                `${t("trace.overview.p50Label")} ${formatDurationMs(summary.p50DurationMs)}`,
                `${t("trace.overview.queueLabel")} ${formatDurationMs(summary.avgQueueMs)}`,
              ]}
            />
          }
          explain={t("trace.overview.latencyExplain")}
        />
        <StatCard
          label={t("trace.overview.executions")}
          value={formatInt(summary.executions)}
          sub={t("trace.overview.subRepositories", { count: props.filters.scopes.length })}
          explain={t("trace.overview.executionsExplain")}
        />
      </div>

      <div className="kpi-grid kpi-detail">
        <StatCard
          label={t("trace.overview.winRate")}
          value={formatPercent(summary.winRate)}
          sub={t("trace.overview.eligibilitySub", {
            rate: formatPercent(summary.eligibilityRate),
          })}
          explain={t("trace.overview.winRateExplain")}
        />
        <StatCard
          label={t("trace.overview.cacheHit")}
          value={formatPercent(summary.cacheHitRate)}
          sub={
            <Fields
              items={[
                `${t("trace.overview.inputLabel")} ${formatCompactTokens(summary.inputTokens)}`,
                `${t("trace.overview.cacheLabel")} ${formatCompactTokens(summary.cacheReadTokens)}`,
              ]}
            />
          }
          explain={t("trace.overview.cacheExplain")}
        >
          <TokenBar
            input={summary.inputTokens}
            output={summary.outputTokens}
            cacheRead={summary.cacheReadTokens}
            cacheWrite={summary.cacheWriteTokens}
            reasoning={summary.reasoningTokens}
          />
        </StatCard>
        <StatCard
          label={t("trace.overview.reasoning")}
          value={formatPercent(summary.reasoningShare)}
          sub={t("trace.overview.reasoningSub", {
            output: formatCompactTokens(summary.outputTokens),
          })}
          explain={t("trace.overview.reasoningExplain")}
        />
      </div>
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">{t("trace.overview.evolution")}</h2>
          <div className="topbar-controls">
            <select
              aria-label={t("trace.overview.metricLabel")}
              className="select"
              value={trendMetric}
              onChange={(e) => setTrendMetric(e.target.value as TrendMetric)}
            >
              <option value="costUsd">{t("trace.overview.costOption")}</option>
              <option value="executions">{t("trace.overview.executionsOption")}</option>
              <option value="failures">{t("trace.overview.failuresOption")}</option>
              <option value="avgScore">
                {t("trace.overview.avgScoreOption", {
                  name: rubricName(preferredScore || ""),
                })}
              </option>
              <option value="p95DurationMs">{t("trace.overview.p95Option")}</option>
            </select>
            <select
              aria-label={t("trace.overview.groupLabel")}
              className="select"
              value={trendGroupBy}
              onChange={(e) => setTrendGroupBy(e.target.value)}
            >
              <option value="patrol.harness">{t("trace.overview.byHarness")}</option>
              <option value="gen_ai.response.model">{t("trace.overview.byModel")}</option>
              <option value="patrol.stage">{t("trace.overview.byStage")}</option>
              <option value="scope">{t("trace.overview.byScope")}</option>
            </select>
            {(props.facets?.evaluationNames.length ?? 0) > 0 && (
              <select
                aria-label={t("trace.overview.seriesLabel")}
                className="select"
                value={preferredScore}
                onChange={(e) => setScoreName(e.target.value)}
              >
                {props.facets?.evaluationNames.map((n) => (
                  // The name a person reads, with the criterion's id in the tooltip.
                  <option key={n} value={n} title={n}>
                    {rubricName(n)}
                  </option>
                ))}
              </select>
            )}
          </div>
        </div>
        {freshness && (
          <p className="stat-sub data-through">
            {t("trace.overview.dataThrough", { time: format.dateTime(freshness) })}
          </p>
        )}
        <StackedDays bars={dailyBars(chartSeries, days)} formatY={formatMetric} />
      </div>

      <div className="two-col">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{t("trace.overview.paretoTitle")}</h2>
            <select
              aria-label={t("trace.overview.paretoAxis")}
              className="select"
              value={paretoX}
              onChange={(e) => setParetoX(e.target.value as "avgCostUsd" | "p95DurationMs")}
            >
              <option value="avgCostUsd">{t("trace.overview.avgCostVsWin")}</option>
              <option value="p95DurationMs">{t("trace.overview.p95VsWin")}</option>
            </select>
          </div>
          <ParetoScatter
            title={t("trace.overview.paretoTitle")}
            points={pareto}
            xLabel={paretoX === "avgCostUsd" ? t("trace.overview.avgCost") : t("trace.overview.p95Label")}
            yLabel={t("trace.overview.winRateAxis")}
            formatX={(v) => (paretoX === "avgCostUsd" ? formatUsd(v) : formatDurationMs(v))}
            formatY={formatPercent}
          />
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{t("trace.overview.signals")}</h2>
          </div>
          {alerts.length === 0 ? (
            <EmptyState title={t("trace.overview.noAlerts")} detail={t("trace.overview.noAlertsDetail")} />
          ) : (
            <div className="stack-sm">
              {alerts.map((a) => (
                <div
                  key={`${a.severity}:${a.title}`}
                  className={`alert-banner${a.severity === "error" ? " error" : ""}`}
                >
                  <div className="alert-title">{a.title}</div>
                  <div>{a.detail}</div>
                </div>
              ))}
            </div>
          )}
          <div className="stat-sub mt-md">
            {t("trace.overview.toolsCalled", {
              value: formatDecimal(summary.toolsPerExec),
            })}
          </div>
          {groups.length > 0 && (
            <div className="stat-sub">
              {t("trace.overview.bestWin", {
                value: groupLabel(
                  [...groups].sort(
                    (a, b) => (computeGroupKpis(b).winRate ?? -1) - (computeGroupKpis(a).winRate ?? -1),
                  )[0]?.key ?? {},
                ),
              })}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
