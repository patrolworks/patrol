import { useEffect, useMemo, useState } from "react";
import { compareArms } from "../analytics/experiments";
import {
  formatCompactTokens,
  formatDecimal,
  formatDurationMs,
  formatInt,
  formatPercent,
  formatScore,
  formatUsd,
  groupLabel,
  MISSING,
  toNumber,
} from "../analytics/format";
import { ApiError } from "../api/client";
import { buildFilterMap, windowBounds } from "../api/filters";
import { fetchCompare, fetchMetric, fetchTrends } from "../api/queries";
import type { CompareGroup, FacetsResponse, TrendSeries } from "../api/types";
import { type TimeChartSeries, TimeSeriesChart } from "../charts/TimeSeriesChart";
import { EmptyState } from "../components/EmptyState";
import type { GlobalFilters } from "../components/TopBar";
import { useT } from "../i18n/index";

type PresetId = "memory" | "effort" | "profile" | "config" | "custom";

export function ExperimentsPage(props: {
  filters: GlobalFilters;
  facets: FacetsResponse | null;
  refreshTick: number;
  onUnauthorized: () => void;
  onLoadingChange: (loading: boolean) => void;
}) {
  const { t } = useT();
  const [preset, setPreset] = useState<PresetId>("memory");
  const [dimKey, setDimKey] = useState("patrol.memory");
  const [valA, setValA] = useState("off");
  const [valB, setValB] = useState("on");
  const [arms, setArms] = useState<{
    a: CompareGroup[];
    b: CompareGroup[];
    trendsA: TrendSeries[];
    trendsB: TrendSeries[];
  }>({ a: [], b: [], trendsA: [], trendsB: [] });
  const [ciGroups, setCiGroups] = useState<CompareGroup[]>([]);
  const [quotaSeries, setQuotaSeries] = useState<TimeChartSeries[]>([]);
  const [error, setError] = useState<string | null>(null);

  const selectPreset = (next: PresetId) => {
    setPreset(next);
    if (next === "memory") {
      setDimKey("patrol.memory");
      setValA("off");
      setValB("on");
    } else if (next === "effort") {
      setDimKey("patrol.effort");
      const list = props.facets?.efforts ?? [];
      setValA(list[0] ?? "medium");
      setValB(list[1] ?? "high");
    } else if (next === "profile") {
      setDimKey("patrol.profile.sha256");
      const list = props.facets?.profileHashes ?? [];
      setValA(list[0] ?? "");
      setValB(list[1] ?? list[0] ?? "");
    } else if (next === "config") {
      setDimKey("patrol.config_hash");
      const list = props.facets?.configHashes ?? [];
      setValA(list[0] ?? "");
      setValB(list[1] ?? list[0] ?? "");
    }
  };

  const { onLoadingChange, onUnauthorized } = props;

  useEffect(() => {
    if (props.filters.scopes.length === 0 || props.refreshTick < 0) return;
    const controller = new AbortController();
    const bounds = windowBounds(props.filters.window);
    const base = buildFilterMap(props.filters);
    const filterA = valA ? { ...base, [dimKey]: valA } : base;
    const filterB = valB ? { ...base, [dimKey]: valB } : base;

    onLoadingChange(true);
    setError(null);

    Promise.all([
      fetchCompare(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          groupBy: [],
          filters: filterA,
        },
        controller.signal,
      ),
      fetchCompare(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          groupBy: [],
          filters: filterB,
        },
        controller.signal,
      ),
      fetchTrends(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          interval: bounds.interval,
          groupBy: [],
          filters: filterA,
        },
        controller.signal,
      ),
      fetchTrends(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          interval: bounds.interval,
          groupBy: [],
          filters: filterB,
        },
        controller.signal,
      ),
      fetchCompare(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          groupBy: ["patrol.harness", "patrol.ci.state"],
          filters: base,
        },
        controller.signal,
      ),
      Promise.all(
        props.filters.scopes.map((scope) =>
          fetchMetric(
            {
              scope,
              name: "patrol.quota.failures",
              stat: "sum",
              since: bounds.since,
              until: bounds.until,
              groupBy: ["patrol.harness", "patrol.phase"],
              interval: bounds.interval,
            },
            controller.signal,
          )
            .then((res) =>
              res.series.map((s) => ({
                id: `${scope}:${JSON.stringify(s.attributes)}`,
                label: `${scope} · ${groupLabel(s.attributes)}`,
                points: s.points.map((pt) => ({
                  time: pt.time,
                  value: toNumber(pt.value),
                })),
              })),
            )
            .catch(() => [] as TimeChartSeries[]),
        ),
      ),
    ])
      .then(([cmpA, cmpB, trA, trB, ci, quotaLists]) => {
        setArms({
          a: cmpA.groups,
          b: cmpB.groups,
          trendsA: trA.series,
          trendsB: trB.series,
        });
        setCiGroups(ci.groups);
        setQuotaSeries(quotaLists.flat());
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : t("trace.exp.loadFailed"));
      })
      .finally(() => {
        if (!controller.signal.aborted) onLoadingChange(false);
      });

    return () => controller.abort();
  }, [props.filters, props.refreshTick, dimKey, valA, valB, onLoadingChange, onUnauthorized, t]);

  const comparison = useMemo(() => compareArms(arms.a, arms.b), [arms.a, arms.b]);

  const abTrendSeries: TimeChartSeries[] = useMemo(() => {
    const out: TimeChartSeries[] = [];
    for (const s of arms.trendsA) {
      out.push({
        id: `A:${JSON.stringify(s.key)}`,
        label: `A (${dimKey}=${valA || "todos"})`,
        points: s.points.map((pt) => ({ time: pt.time, value: pt.executions })),
      });
    }
    for (const s of arms.trendsB) {
      out.push({
        id: `B:${JSON.stringify(s.key)}`,
        label: t("trace.exp.seriesB", { dim: dimKey, value: valB || t("trace.exp.all") }),
        points: s.points.map((pt) => ({ time: pt.time, value: pt.executions })),
      });
    }
    return out;
  }, [arms.trendsA, arms.trendsB, dimKey, valA, valB, t]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("trace.exp.title")}</h1>
        </div>
        <div className="topbar-controls">
          {(
            [
              ["memory", t("trace.exp.presetMemory")],
              ["effort", t("trace.exp.presetEffort")],
              ["profile", t("trace.exp.presetProfile")],
              ["config", t("trace.exp.presetConfig")],
              ["custom", t("trace.exp.presetCustom")],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={`btn${preset === id ? " btn-active" : ""}`}
              onClick={() => selectPreset(id)}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="alert-banner error" role="alert">
          {error}
        </div>
      )}

      <div className="panel">
        {/* The presets are the buttons above; the fields of the attributes and the two arms are the custom mode. */}
        {preset === "custom" && (
          <div className="topbar-controls">
            <label className="stat-label">
              {t("trace.exp.attribute")}{" "}
              <input
                className="input mono"
                value={dimKey}
                onChange={(e) => {
                  setPreset("custom");
                  setDimKey(e.target.value);
                }}
              />
            </label>
            <label className="stat-label">
              {t("trace.exp.armA")}{" "}
              <input className="input mono" value={valA} onChange={(e) => setValA(e.target.value)} />
            </label>
            <label className="stat-label">
              {t("trace.exp.armB")}{" "}
              <input className="input mono" value={valB} onChange={(e) => setValB(e.target.value)} />
            </label>
          </div>
        )}

        {(comparison.a.executions === 0 || comparison.b.executions === 0) && (
          <div className="alert-banner alert-banner-top" role="status">
            {t("trace.compare.armEmpty")}
          </div>
        )}

        {comparison.smallSampleWarning && (
          <div className="alert-banner alert-banner-top">
            {t("trace.exp.smallSample", {
              a: comparison.a.executions,
              b: comparison.b.executions,
            })}
          </div>
        )}

        <div className="table-wrap table-wrap-top">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("trace.exp.metric")}</th>
                <th>{t("trace.exp.headerA", { value: valA || t("trace.exp.all") })}</th>
                <th>{t("trace.exp.headerB", { value: valB || t("trace.exp.all") })}</th>
                <th>{t("trace.exp.delta")}</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>{t("trace.exp.executionsFailures")}</td>
                <td className="num">
                  {formatInt(comparison.a.executions)} / {formatInt(comparison.a.failures)}
                </td>
                <td className="num">
                  {formatInt(comparison.b.executions)} / {formatInt(comparison.b.failures)}
                </td>
                <td className="num">{formatInt(comparison.b.executions - comparison.a.executions)}</td>
              </tr>
              <tr>
                <td>{t("trace.exp.winRate")}</td>
                <td className="num">{formatPercent(comparison.a.winRate)}</td>
                <td className="num">{formatPercent(comparison.b.winRate)}</td>
                <td className="num">{formatPercent(comparison.deltaWinRate)}</td>
              </tr>
              <tr>
                <td>{t("trace.exp.eligibility")}</td>
                <td className="num">{formatPercent(comparison.a.eligibilityRate)}</td>
                <td className="num">{formatPercent(comparison.b.eligibilityRate)}</td>
                <td className="num">{formatPercent(comparison.deltaEligibility)}</td>
              </tr>
              <tr>
                <td>{t("trace.exp.avgScore")}</td>
                <td className="num">{formatScore(comparison.a.avgTotalScore)}</td>
                <td className="num">{formatScore(comparison.b.avgTotalScore)}</td>
                <td className="num">{formatScore(comparison.deltaTotalScore)}</td>
              </tr>
              <tr>
                <td>{t("trace.exp.tokens")}</td>
                <td className="num">
                  {formatCompactTokens(comparison.a.inputTokens)} / {formatCompactTokens(comparison.a.outputTokens)}
                </td>
                <td className="num">
                  {formatCompactTokens(comparison.b.inputTokens)} / {formatCompactTokens(comparison.b.outputTokens)}
                </td>
                <td className="num">
                  {comparison.tokenRatioBoverA === null
                    ? MISSING
                    : `${formatDecimal(comparison.tokenRatioBoverA, 2)}\u00d7`}
                </td>
              </tr>
              <tr>
                <td>{t("trace.exp.costPerWin")}</td>
                <td className="num">{formatUsd(comparison.a.costPerWin)}</td>
                <td className="num">{formatUsd(comparison.b.costPerWin)}</td>
                <td className="num">{formatUsd(comparison.deltaCostPerWin)}</td>
              </tr>
              <tr>
                <td>{t("trace.exp.p95")}</td>
                <td className="num">{formatDurationMs(comparison.a.p95DurationMs)}</td>
                <td className="num">{formatDurationMs(comparison.b.p95DurationMs)}</td>
                <td className="num">{formatDurationMs(comparison.deltaP95DurationMs)}</td>
              </tr>
              <tr>
                <td>{t("trace.exp.toolsPerExec")}</td>
                <td className="num">
                  {comparison.a.toolsPerExec === null
                    ? MISSING
                    : comparison.a.toolsPerExec.toFixed(1).replace(".", ",")}
                </td>
                <td className="num">
                  {comparison.b.toolsPerExec === null
                    ? MISSING
                    : comparison.b.toolsPerExec.toFixed(1).replace(".", ",")}
                </td>
                <td className="num">
                  {comparison.deltaToolsPerExec === null
                    ? MISSING
                    : comparison.deltaToolsPerExec.toFixed(1).replace(".", ",")}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div className="two-col">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{t("trace.exp.ab")}</h2>
          </div>
          <TimeSeriesChart title={t("trace.exp.abTitle")} series={abTrendSeries} formatY={formatInt} />
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{t("trace.exp.quota")}</h2>
          </div>
          <TimeSeriesChart title={t("trace.exp.quotaTitle")} series={quotaSeries} formatY={formatInt} />
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">{t("trace.exp.ci")}</h2>
        </div>
        {ciGroups.length === 0 ? (
          <EmptyState title={t("trace.exp.ciEmpty")} detail={t("trace.exp.ciEmptyDetail")} />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t("trace.exp.harness")}</th>
                  <th>{t("trace.exp.ciState")}</th>
                  <th>{t("trace.exp.executions")}</th>
                  <th>{t("trace.exp.failures")}</th>
                </tr>
              </thead>
              <tbody>
                {ciGroups.map((g) => (
                  <tr key={JSON.stringify(g.key)}>
                    <td>{g.key["patrol.harness"] ?? MISSING}</td>
                    <td>{g.key["patrol.ci.state"] ?? MISSING}</td>
                    <td className="num">{formatInt(g.executions)}</td>
                    <td className="num">{formatInt(g.failures)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
