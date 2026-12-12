import { useEffect, useMemo, useState } from "react";
import {
  formatDecimal,
  formatDurationMs,
  formatInt,
  formatPercent,
  MISSING,
  measuredDuration,
} from "../analytics/format";
import { toolMatrix } from "../analytics/tool-matrix";
import { measuredNote, type ToolRow, toolRows } from "../analytics/tool-rows";
import { ApiError } from "../api/client";
import { buildFilterMap, windowBounds } from "../api/filters";
import { fetchCompare, fetchTools } from "../api/queries";
import type { CompareGroup, ToolGroup } from "../api/types";
import { type Column, DataTable } from "../components/DataTable";
import type { GlobalFilters } from "../components/TopBar";
import { useT } from "../i18n/index";

type BottleneckRow = {
  harness: string;
  executions: number;
  avgTotalMs: number | null;
  queueMs: number | null;
  toolMs: number | null;
  inferenceMs: number | null;
};

export function ToolsPage(props: {
  filters: GlobalFilters;
  refreshTick: number;
  onUnauthorized: () => void;
  onLoadingChange: (loading: boolean) => void;
}) {
  const { t } = useT();
  const [tools, setTools] = useState<ToolGroup[]>([]);
  const [matrix, setMatrix] = useState<ToolGroup[]>([]);
  const [harnessGroups, setHarnessGroups] = useState<CompareGroup[]>([]);
  const [error, setError] = useState<string | null>(null);

  const { onLoadingChange, onUnauthorized } = props;

  useEffect(() => {
    if (props.filters.scopes.length === 0 || props.refreshTick < 0) return;
    const controller = new AbortController();
    const bounds = windowBounds(props.filters.window);
    const filterMap = buildFilterMap(props.filters);

    onLoadingChange(true);
    setError(null);

    Promise.all([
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
      fetchTools(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          groupBy: ["patrol.harness", "gen_ai.tool.name"],
          filters: filterMap,
        },
        controller.signal,
      ),
      fetchCompare(
        {
          scopes: props.filters.scopes,
          since: bounds.since,
          until: bounds.until,
          groupBy: ["patrol.harness"],
          filters: filterMap,
        },
        controller.signal,
      ),
    ])
      .then(([tl, mx, cmp]) => {
        setTools(tl.groups);
        setMatrix(mx.groups);
        setHarnessGroups(cmp.groups);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : t("trace.tools.loadFailed"));
      })
      .finally(() => {
        if (!controller.signal.aborted) onLoadingChange(false);
      });

    return () => controller.abort();
  }, [props.filters, props.refreshTick, onLoadingChange, onUnauthorized, t]);

  // One row per tool, whatever the harness called it, and only the measured calls in its latencies.
  const ranking: ToolRow[] = useMemo(() => toolRows(tools), [tools]);

  const measurement = (ms: number | null, row: ToolRow) => {
    const note = measuredNote(row);
    const value = formatDurationMs(measuredDuration(ms));
    return note === null ? value : <abbr title={t("trace.tools.measuredNote", { measured: note })}>{value}</abbr>;
  };

  const bottlenecks: BottleneckRow[] = useMemo(() => {
    const toolSumByHarness = new Map<string, number>();
    for (const row of matrix) {
      const h = row.key["patrol.harness"] ?? MISSING;
      toolSumByHarness.set(h, (toolSumByHarness.get(h) ?? 0) + row.totalDurationMs);
    }
    return harnessGroups.map((g) => {
      const harness = g.key["patrol.harness"] ?? MISSING;
      const toolTotal = toolSumByHarness.get(harness) ?? 0;
      const toolMs = g.executions > 0 ? toolTotal / g.executions : null;
      const queueMs = g.avgQueueMs;
      const avgTotalMs = g.avgDurationMs;
      const inferenceMs = avgTotalMs !== null ? Math.max(0, avgTotalMs - (toolMs ?? 0) - (queueMs ?? 0)) : null;
      return {
        harness,
        executions: g.executions,
        avgTotalMs,
        queueMs,
        toolMs,
        inferenceMs,
      };
    });
  }, [harnessGroups, matrix]);

  const toolColumns: Column<ToolRow>[] = [
    {
      id: "name",
      label: t("trace.tools.tool"),
      sortValue: (r) => r.tool,
      render: (r) => (
        <div className="group-cell">
          <strong className="group-main">{r.tool}</strong>
          <span className="group-sub">{r.agents.join(", ")}</span>
        </div>
      ),
    },
    {
      id: "calls",
      label: t("trace.tools.calls"),
      numeric: true,
      sortValue: (r) => r.calls,
      render: (r) => formatInt(r.calls),
    },
    {
      id: "callsPerExec",
      label: t("trace.tools.callsExec"),
      numeric: true,
      sortValue: (r) => r.callsPerExec,
      render: (r) => formatDecimal(r.callsPerExec),
    },
    {
      id: "errorRate",
      label: t("trace.tools.errors"),
      numeric: true,
      sortValue: (r) => r.errorRate,
      render: (r) => `${formatInt(r.errors)} (${formatPercent(r.errorRate)})`,
    },
    {
      id: "p50",
      label: t("trace.tools.p50"),
      numeric: true,
      sortValue: (r) => r.p50Ms,
      render: (r) => measurement(r.p50Ms, r),
    },
    {
      id: "p95",
      label: t("trace.tools.p95"),
      numeric: true,
      sortValue: (r) => r.p95Ms,
      render: (r) => measurement(r.p95Ms, r),
    },
    {
      id: "total",
      label: t("trace.tools.total"),
      numeric: true,
      sortValue: (r) => r.totalMs,
      render: (r) => measurement(r.totalMs, r),
    },
  ];

  const harnesses = useMemo(() => [...new Set(matrix.map((m) => m.key["patrol.harness"] ?? MISSING))].sort(), [matrix]);
  // The same names and the same counts as the table above: one view of the tools, not two.
  const toolMatrixView = useMemo(
    () => toolMatrix(matrix, { tools: ranking.slice(0, 10).map((row) => row.tool) }),
    [matrix, ranking],
  );

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("trace.tools.title")}</h1>
        </div>
      </div>

      {error && (
        <div className="alert-banner error" role="alert">
          {error}
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">{t("trace.tools.bottlenecks")}</h2>
        </div>
        {bottlenecks.length === 0 ? (
          <div className="stat-sub">{t("trace.tools.empty")}</div>
        ) : (
          // One table, four measures and a 3px share bar: the stacked bars drew a segment for what was never
          // measured, and colours that read as error and success instead of entities.
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t("trace.arena.group")}</th>
                  <th className="num">{t("trace.tools.queue")}</th>
                  <th className="num">{t("trace.tools.tools")}</th>
                  <th className="num">{t("trace.tools.inference")}</th>
                  <th className="num">{t("trace.tools.total")}</th>
                  <th>{t("trace.tools.share")}</th>
                </tr>
              </thead>
              <tbody>
                {bottlenecks.map((row) => {
                  const measured = [row.queueMs, row.toolMs, row.inferenceMs].filter(
                    (value): value is number => measuredDuration(value) !== null,
                  );
                  const sum = measured.reduce((total, value) => total + value, 0);
                  const parts = [
                    {
                      key: "queue",
                      label: t("trace.tools.queue"),
                      value: measuredDuration(row.queueMs),
                      tone: "var(--rule-strong)",
                    },
                    {
                      key: "tools",
                      label: t("trace.tools.tools"),
                      value: measuredDuration(row.toolMs),
                      tone: "var(--faint)",
                    },
                    {
                      key: "inference",
                      label: t("trace.tools.inference"),
                      value: measuredDuration(row.inferenceMs),
                      tone: "var(--muted)",
                    },
                  ];
                  return (
                    <tr key={row.harness}>
                      <td>
                        <strong>{row.harness}</strong>
                      </td>
                      {parts.map((part) => (
                        <td className="num" key={part.key}>
                          {part.value === null ? (
                            <abbr className="na" title={t("trace.tools.unmeasured")}>
                              {MISSING}
                            </abbr>
                          ) : (
                            formatDurationMs(part.value)
                          )}
                        </td>
                      ))}
                      <td className="num">{formatDurationMs(measuredDuration(row.avgTotalMs))}</td>
                      <td>
                        <span className="share-bar" aria-hidden="true">
                          {parts.map((part) =>
                            part.value === null || sum === 0 ? null : (
                              <span
                                key={part.key}
                                className="share-seg"
                                style={{ width: `${(part.value / sum) * 100}%`, background: part.tone }}
                                title={`${part.label}: ${formatDurationMs(part.value)}`}
                              />
                            ),
                          )}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">{t("trace.tools.where")}</h2>
        </div>
        <DataTable
          rows={ranking}
          columns={toolColumns}
          rowKey={(r) => r.id}
          initialSort={{ id: "calls", dir: "desc" }}
        />
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">{t("trace.tools.matrix")}</h2>
        </div>
        {toolMatrixView.rows.length === 0 || toolMatrixView.agents.length === 0 ? (
          <div className="stat-sub">{t("trace.tools.noCross")}</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t("trace.tools.tool")}</th>
                  {toolMatrixView.agents.map((agent) => (
                    <th key={agent} className="num">
                      {agent}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {toolMatrixView.rows.map((row) => (
                  <tr key={row.tool}>
                    <td className="mono">{row.tool}</td>
                    {toolMatrixView.agents.map((agent) => {
                      const cell = row.cells.get(agent);
                      return (
                        <td key={agent} className="num">
                          {cell === undefined ? (
                            <abbr className="na" title={t("trace.tools.noCall")}>
                              {MISSING}
                            </abbr>
                          ) : (
                            <span>
                              {formatInt(cell.calls)}{" "}
                              {cell.errors > 0 && <span className="badge badge-warn">{cell.errors} err</span>}
                            </span>
                          )}
                        </td>
                      );
                    })}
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
