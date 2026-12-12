import { useEffect, useMemo, useState } from "react";
import { type ArenaRow, arenaRows } from "../analytics/arena-rows";
import {
  formatCompactTokens,
  formatDecimal,
  formatDurationMs,
  formatInt,
  formatPercent,
  formatUsd,
  MISSING,
} from "../analytics/format";
import { buildRubricMatrix } from "../analytics/rubric";
import { ApiError } from "../api/client";
import { buildFilterMap, windowBounds } from "../api/filters";
import { fetchCompare } from "../api/queries";
import type { CompareGroup } from "../api/types";
import { RubricHeatmap } from "../charts/RubricHeatmap";
import { type Column, DataTable } from "../components/DataTable";
import type { GlobalFilters } from "../components/TopBar";
import { type Key, useT } from "../i18n";

const PRESET_KEYS: { label: string; groupBy: string[] }[] = [
  {
    label: "trace.arena.presetHarnessModel",
    groupBy: ["patrol.harness", "gen_ai.response.model"],
  },
  {
    label: "trace.arena.presetHarnessStage",
    groupBy: ["patrol.harness", "patrol.stage"],
  },
  { label: "trace.arena.presetHarnessScope", groupBy: ["patrol.harness", "scope"] },
  {
    label: "trace.arena.presetHarnessError",
    groupBy: ["patrol.harness", "error.type"],
  },
];

export function ArenaPage(props: {
  filters: GlobalFilters;
  refreshTick: number;
  onUnauthorized: () => void;
  onLoadingChange: (loading: boolean) => void;
  onOpenSessions: (extraFilter: Record<string, string>) => void;
}) {
  const { t } = useT();
  const [groupBy, setGroupBy] = useState<string[]>(PRESET_KEYS[0]?.groupBy ?? []);
  const [groups, setGroups] = useState<CompareGroup[]>([]);
  const [truncated, setTruncated] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const { onLoadingChange, onUnauthorized } = props;

  useEffect(() => {
    if (props.filters.scopes.length === 0 || props.refreshTick < 0) return;
    const controller = new AbortController();
    const bounds = windowBounds(props.filters.window);
    onLoadingChange(true);
    setError(null);

    fetchCompare(
      {
        scopes: props.filters.scopes,
        since: bounds.since,
        until: bounds.until,
        groupBy,
        filters: buildFilterMap(props.filters),
      },
      controller.signal,
    )
      .then((res) => {
        setGroups(res.groups);
        setTruncated(res.truncated);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : t("trace.arena.loadFailed"));
      })
      .finally(() => {
        if (!controller.signal.aborted) onLoadingChange(false);
      });

    return () => controller.abort();
  }, [props.filters, props.refreshTick, groupBy, onLoadingChange, onUnauthorized, t]);

  const unrecorded = t("trace.arena.modelUnrecorded");
  // One view of the groups: a dimension the telemetry did not record says so, in the table and in the heatmap alike.
  const labelled = useMemo(
    () =>
      groups.map((group) => ({
        ...group,
        key: Object.fromEntries(
          Object.entries(group.key).map(([dimension, value]) => [
            dimension,
            dimension === "patrol.harness" || (value !== null && value !== "") ? value : unrecorded,
          ]),
        ),
      })),
    [groups, unrecorded],
  );
  const rows: ArenaRow[] = useMemo(
    () => arenaRows(labelled, { agentKey: "patrol.harness", unrecorded }),
    [labelled, unrecorded],
  );

  const matrix = useMemo(() => buildRubricMatrix(labelled.slice(0, 12)), [labelled]);

  const columns: Column<ArenaRow>[] = [
    {
      id: "label",
      label: t("trace.arena.group"),
      sortValue: (r) => r.label,
      // The agent on top, the model smaller under it: the name of a model is never broken in the middle.
      render: (r) => {
        const [main, ...rest] = r.fields;
        return (
          <div className="group-cell">
            <strong className="group-main">{main ?? MISSING}</strong>
            {rest.length > 0 && <span className="group-sub">{rest.join(", ")}</span>}
          </div>
        );
      },
    },
    {
      id: "executions",
      label: t("trace.arena.executions"),
      numeric: true,
      sortValue: (r) => r.kpi.executions,
      render: (r) => formatInt(r.kpi.executions),
    },
    {
      id: "failureRate",
      label: t("trace.arena.failures"),
      numeric: true,
      sortValue: (r) => r.kpi.failureRate,
      render: (r) => `${formatInt(r.kpi.failures)} (${formatPercent(r.kpi.failureRate)})`,
    },
    {
      id: "winRate",
      label: t("trace.arena.winRate"),
      numeric: true,
      sortValue: (r) => r.kpi.winRate,
      render: (r) => formatPercent(r.kpi.winRate),
    },
    {
      id: "eligibility",
      label: t("trace.arena.eligible"),
      numeric: true,
      sortValue: (r) => r.kpi.eligibilityRate,
      render: (r) => formatPercent(r.kpi.eligibilityRate),
    },
    {
      id: "costPerWin",
      label: t("trace.arena.costPerWin"),
      numeric: true,
      sortValue: (r) => r.kpi.costPerWin,
      render: (r) => formatUsd(r.kpi.costPerWin),
    },
    {
      id: "cost",
      label: t("trace.arena.cost"),
      numeric: true,
      sortValue: (r) => r.kpi.costUsd,
      // A price that is not complete is a dash with the reason; the number that is there keeps its own line.
      render: (r) => (
        <div className="cost-cell">
          {r.kpi.costUsd === null ? (
            <abbr className="na" title={t("trace.arena.partial", { count: r.kpi.unpriced })}>
              {MISSING}
            </abbr>
          ) : (
            <span className="num">{formatUsd(r.kpi.costUsd)}</span>
          )}
          {r.kpi.costUsd !== null && r.kpi.unpriced > 0 && (
            <abbr className="na" title={t("trace.arena.partial", { count: r.kpi.unpriced })}>
              {MISSING}
            </abbr>
          )}
        </div>
      ),
    },
    {
      id: "cacheHit",
      label: t("trace.arena.cacheHit"),
      numeric: true,
      sortValue: (r) => r.kpi.cacheHitRate,
      render: (r) => formatPercent(r.kpi.cacheHitRate),
    },
    {
      id: "tokens",
      label: t("trace.arena.tokens"),
      numeric: true,
      sortValue: (r) => r.kpi.inputTokens,
      render: (r) => `${formatCompactTokens(r.kpi.inputTokens)} / ${formatCompactTokens(r.kpi.outputTokens)}`,
    },
    {
      id: "p95",
      label: t("trace.arena.p95"),
      numeric: true,
      sortValue: (r) => r.kpi.p95DurationMs,
      render: (r) => formatDurationMs(r.kpi.p95DurationMs),
    },
    {
      id: "tools",
      label: t("trace.arena.tools"),
      numeric: true,
      sortValue: (r) => r.kpi.toolsPerExec,
      render: (r) => formatDecimal(r.kpi.toolsPerExec),
    },
  ];

  return (
    <>
      {/* One level of control: the view is a tab above, and how the rows are grouped is this select. */}
      <div className="page-header">
        <label className="field">
          <span>{t("trace.compare.groupBy")}</span>
          <select
            className="select"
            value={PRESET_KEYS.findIndex((preset) => JSON.stringify(preset.groupBy) === JSON.stringify(groupBy))}
            onChange={(event) => setGroupBy(PRESET_KEYS[Number(event.target.value)]?.groupBy ?? [])}
          >
            {PRESET_KEYS.map((preset, index) => (
              <option key={preset.label} value={index}>
                {t(preset.label as Key)}
              </option>
            ))}
          </select>
        </label>
      </div>

      {error && (
        <div className="alert-banner error" role="alert">
          {error}
        </div>
      )}
      {truncated && <div className="alert-banner">{t("trace.arena.truncated")}</div>}

      <div className="panel">
        <DataTable
          rows={rows}
          columns={columns}
          rowKey={(r) => r.id}
          initialSort={{ id: "executions", dir: "desc" }}
          onRowClick={(row) => {
            const extra: Record<string, string> = {};
            for (const [k, v] of Object.entries(row.rawKey)) {
              if (v !== null && k !== "scope") extra[k] = v;
            }
            props.onOpenSessions(extra);
          }}
        />
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">{t("trace.arena.heatmap")}</h2>
          <span className="stat-sub">{t("trace.arena.heatmapSub")}</span>
        </div>
        <RubricHeatmap matrix={matrix} />
      </div>
    </>
  );
}
