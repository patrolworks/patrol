import { useEffect, useState } from "react";
import { Fields } from "../../../fields.tsx";
import { formatCompactTokens, formatDateTime, formatInt, formatUsd, MISSING } from "../analytics/format";
import { rubricName, rubricScore } from "../analytics/rubric-names";
import { orderedStages } from "../analytics/stages";
import { ApiError } from "../api/client";
import { buildFilterMap, windowBounds } from "../api/filters";
import { searchSessions } from "../api/queries";
import type { CrossSessionSummary } from "../api/types";
import { type Column, DataTable } from "../components/DataTable";
import type { GlobalFilters } from "../components/TopBar";
import { useT } from "../i18n/index";

export function SessionsPage(props: {
  filters: GlobalFilters;
  extraFilters: Record<string, string>;
  refreshTick: number;
  onClearExtra: () => void;
  onUnauthorized: () => void;
  onLoadingChange: (loading: boolean) => void;
  onOpenDetail: (scope: string, sessionId: string) => void;
}) {
  const { t } = useT();
  const [query, setQuery] = useState("");
  const [onlyErrors, setOnlyErrors] = useState(false);
  const [sessions, setSessions] = useState<CrossSessionSummary[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);

  const { onLoadingChange, onUnauthorized } = props;

  useEffect(() => {
    if (props.filters.scopes.length === 0 || props.refreshTick < 0) return;
    const controller = new AbortController();
    const bounds = windowBounds(props.filters.window);
    const filterMap = {
      ...buildFilterMap(props.filters),
      ...props.extraFilters,
    };

    onLoadingChange(true);
    setError(null);
    searchSessions(
      {
        scopes: props.filters.scopes,
        since: bounds.since,
        until: bounds.until,
        filters: filterMap,
        ...(onlyErrors ? { hasError: true } : {}),
        ...(query.trim() ? { query: query.trim() } : {}),
        limit: 50,
      },
      controller.signal,
    )
      .then((res) => {
        setSessions(res.sessions);
        setNextCursor(res.nextCursor);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : t("trace.sessions.searchFailed"));
      })
      .finally(() => {
        if (!controller.signal.aborted) onLoadingChange(false);
      });

    return () => controller.abort();
  }, [props.filters, props.extraFilters, props.refreshTick, query, onlyErrors, onLoadingChange, onUnauthorized, t]);

  async function loadMore() {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    const bounds = windowBounds(props.filters.window);
    try {
      const res = await searchSessions({
        scopes: props.filters.scopes,
        since: bounds.since,
        until: bounds.until,
        filters: { ...buildFilterMap(props.filters), ...props.extraFilters },
        ...(onlyErrors ? { hasError: true } : {}),
        ...(query.trim() ? { query: query.trim() } : {}),
        limit: 50,
        cursor: nextCursor,
      });
      setSessions((prev) => [...prev, ...res.sessions]);
      setNextCursor(res.nextCursor);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setError(err instanceof Error ? err.message : t("trace.sessions.pageFailed"));
    } finally {
      setLoadingMore(false);
    }
  }

  const columns: Column<CrossSessionSummary>[] = [
    {
      id: "session",
      label: t("trace.sessions.session"),
      sortValue: (s) => s.sessionId,
      render: (s) => (
        <div>
          <div className="row-main">
            <strong className="mono">{s.sessionId}</strong>{" "}
            {s.harnesses.map((h) => (
              <span key={h} className="chip">
                {h}
              </span>
            ))}
          </div>
          <div className="row-sub mono">
            <Fields items={[s.scope, s.issue, s.models.join(", ")]} />
          </div>
        </div>
      ),
    },
    {
      id: "flow",
      label: t("trace.sessions.flow"),
      render: (s) => (
        <div>
          <div className="row-main">
            {/* A stepper, not a pile of chips: the stages are a sequence, and the one it stopped at is warm. */}
            {s.stages.length === 0 ? (
              MISSING
            ) : (
              <ol className="stepper">
                {orderedStages(s.stages).map((st) => {
                  // The summary does not say which stage failed. Until it does, no stage is warm: the run's own chip
                  // carries the errors, and a colour here would be an invention.
                  return (
                    <li className="step" key={`${s.sessionId}-${st}`}>
                      <span className="step-dot" aria-hidden="true" />
                      <span className="step-label">{st}</span>
                    </li>
                  );
                })}
              </ol>
            )}
          </div>
          <div className="row-sub num">
            {t("trace.sessions.execSpans", {
              exec: formatInt(s.executions),
              spans: formatInt(s.spans),
            })}
            <br />
            {t("trace.sessions.tokens", {
              input: formatCompactTokens(s.inputTokens),
              output: formatCompactTokens(s.outputTokens),
            })}
          </div>
        </div>
      ),
    },
    {
      id: "cost",
      label: t("trace.sessions.cost"),
      numeric: true,
      sortValue: (s) => s.costUsd,
      render: (s) => (
        <div>
          <div className="row-main num">
            {formatUsd(s.costUsd)}{" "}
            {s.errors > 0 && (
              <span className="badge badge-error">{t("trace.sessions.errors", { count: formatInt(s.errors) })}</span>
            )}
          </div>
          <div className="row-sub">
            {s.unpriced > 0 ? t("trace.sessions.partial", { count: s.unpriced }) : t("trace.sessions.fullPrice")}
          </div>
        </div>
      ),
    },
    {
      id: "scores",
      label: t("trace.sessions.signals"),
      render: (s) =>
        s.scores.length === 0 ? (
          MISSING
        ) : (
          <Fields items={s.scores.slice(0, 3).map((sc) => `${rubricName(sc.name)} ${rubricScore(sc.avg)}`)} />
        ),
    },
    {
      id: "endedAt",
      label: t("trace.sessions.activity"),
      numeric: true,
      sortValue: (s) => s.endedAt,
      render: (s) => <span className="nowrap">{formatDateTime(s.endedAt)}</span>,
    },
  ];

  const extraEntries = Object.entries(props.extraFilters);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("trace.sessions.title")}</h1>
        </div>

        <div className="topbar-controls">
          <input
            type="search"
            className="input mono"
            aria-label={t("trace.sessions.searchLabel")}
            placeholder={t("trace.sessions.searchPlaceholder")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <label className="stat-label check-inline">
            <input type="checkbox" checked={onlyErrors} onChange={(e) => setOnlyErrors(e.target.checked)} />
            {t("trace.sessions.onlyErrors")}
          </label>
        </div>
      </div>

      {extraEntries.length > 0 && (
        <div className="panel panel-inline">
          <span className="stat-label">{t("trace.sessions.extra")}</span>
          {extraEntries.map(([k, v]) => (
            <span key={k} className="badge mono">
              {k}={v}
            </span>
          ))}
          <button type="button" className="btn" onClick={props.onClearExtra}>
            {t("trace.sessions.clear")}
          </button>
        </div>
      )}

      {error && (
        <div className="alert-banner error" role="alert">
          {error}
        </div>
      )}

      <div className="panel">
        <DataTable
          rows={sessions}
          columns={columns}
          rowKey={(s) => `${s.scope}:${s.sessionId}`}
          initialSort={{ id: "endedAt", dir: "desc" }}
          onRowClick={(s) => props.onOpenDetail(s.scope, s.sessionId)}
        />
        {nextCursor && (
          <div className="mt-md">
            <button type="button" className="btn" onClick={loadMore} disabled={loadingMore}>
              {loadingMore ? t("trace.sessions.loading") : t("trace.sessions.loadMore")}
            </button>
          </div>
        )}
      </div>
    </>
  );
}
