import { useEffect, useMemo, useState } from "react";
import { Fields } from "../../../fields.tsx";
import {
  formatCompactTokens,
  formatDateTime,
  formatDurationMs,
  formatScore,
  formatUsd,
  MISSING,
} from "../analytics/format";
import { buildWaterfall } from "../analytics/waterfall";
import { ApiError } from "../api/client";
import { fetchSessionDetail } from "../api/queries";
import type { SessionDetailResponse } from "../api/types";
import { SpanWaterfall } from "../charts/SpanWaterfall";
import { useT } from "../i18n/index";

export function SessionDetailPage(props: {
  scope: string;
  sessionId: string;
  refreshTick: number;
  onBack: () => void;
  onUnauthorized: () => void;
  onLoadingChange: (loading: boolean) => void;
}) {
  const { t } = useT();
  const [data, setData] = useState<SessionDetailResponse | null>(null);
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);

  const { onLoadingChange, onUnauthorized } = props;

  useEffect(() => {
    if (props.refreshTick < 0) return;
    const controller = new AbortController();
    onLoadingChange(true);
    setError(null);
    fetchSessionDetail({ scope: props.scope, sessionId: props.sessionId, limit: 200 }, controller.signal)
      .then((res) => {
        setData(res);
        setSelectedSpanId(res.spans[0]?.spanId ?? null);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : t("trace.sdetail.loadFailed"));
      })
      .finally(() => {
        if (!controller.signal.aborted) onLoadingChange(false);
      });

    return () => controller.abort();
  }, [props.scope, props.sessionId, props.refreshTick, onLoadingChange, onUnauthorized, t]);

  async function loadMore() {
    if (!data?.nextCursor || loadingMore) return;
    setLoadingMore(true);
    try {
      const more = await fetchSessionDetail({
        scope: props.scope,
        sessionId: props.sessionId,
        limit: 200,
        cursor: data.nextCursor,
      });
      setData((prev) =>
        prev
          ? {
              ...more,
              spans: [...prev.spans, ...more.spans],
              logs: [...prev.logs, ...more.logs],
              evaluations: [...prev.evaluations, ...more.evaluations],
            }
          : more,
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setError(err instanceof Error ? err.message : t("trace.sdetail.pageFailed"));
    } finally {
      setLoadingMore(false);
    }
  }

  const timeline = useMemo(
    () => (data ? buildWaterfall(data.spans, data.logs, data.evaluations) : buildWaterfall([], [], [])),
    [data],
  );

  const selected = useMemo(
    () => timeline.nodes.find((n) => n.span.spanId === selectedSpanId) ?? timeline.nodes[0] ?? null,
    [timeline.nodes, selectedSpanId],
  );

  return (
    <>
      <div className="page-header">
        <div>
          <button type="button" className="btn" onClick={props.onBack}>
            {t("trace.sdetail.back")}
          </button>
          <h1 className="page-title">{t("trace.sdetail.title", { id: props.sessionId })}</h1>
          <p className="page-subtitle">
            <Fields
              items={[
                t("trace.sdetail.repository", { repository: props.scope }),
                t("trace.sdetail.duration", { duration: formatDurationMs(timeline.totalDurationMs) }),
              ]}
            />
          </p>
        </div>
        {data?.nextCursor && (
          <button type="button" className="btn" onClick={loadMore} disabled={loadingMore}>
            {loadingMore ? t("trace.sdetail.loading") : t("trace.sdetail.loadMore")}
          </button>
        )}
      </div>

      {error && (
        <div className="alert-banner error" role="alert">
          {error}
        </div>
      )}

      <div className="two-col">
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{t("trace.sdetail.waterfall")}</h2>
            <span className="stat-sub">{t("trace.sdetail.spans", { count: timeline.nodes.length })}</span>
          </div>
          <SpanWaterfall
            nodes={timeline.nodes}
            selectedSpanId={selected?.span.spanId ?? null}
            onSelect={setSelectedSpanId}
          />
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{t("trace.sdetail.inspector")}</h2>
          </div>
          {!selected ? (
            <div className="stat-sub">{t("trace.sdetail.selectSpan")}</div>
          ) : (
            <div className="stack-md">
              <div>
                <strong className="mono">{selected.span.name}</strong>
                <div className="stat-sub mono">
                  <Fields
                    items={[
                      selected.span.operation ?? MISSING,
                      `${t("trace.detail.status")} ${selected.span.status}`,
                      selected.span.errorType ?? null,
                    ]}
                  />
                </div>
                {selected.span.statusMessage && (
                  <div className="alert-banner error alert-banner-tight">{selected.span.statusMessage}</div>
                )}
              </div>

              <div className="kpi-grid">
                <div>
                  <div className="stat-label">{t("trace.sdetail.modelProvider")}</div>
                  <div className="mono">
                    {selected.span.responseModel ?? selected.span.requestModel ?? MISSING} (
                    {selected.span.providerName ?? MISSING})
                  </div>
                </div>
                <div>
                  <div className="stat-label">{t("trace.sdetail.costApiVsReported")}</div>
                  <div className="num">
                    {formatUsd(selected.span.costUsd)} vs {formatUsd(selected.span.reportedCostUsd)}
                  </div>
                  <div className="stat-sub">
                    {t("trace.sdetail.pricingTable", {
                      version: selected.span.pricingVersion ?? MISSING,
                    })}
                  </div>
                </div>
                <div>
                  <div className="stat-label">{t("trace.sdetail.tokens")}</div>
                  <div className="num">
                    {t("trace.sdetail.tokensInOut", {
                      input: formatCompactTokens(selected.span.usage.input),
                      output: formatCompactTokens(selected.span.usage.output),
                    })}
                  </div>
                  <div className="stat-sub num">
                    {t("trace.sdetail.cache", {
                      read: formatCompactTokens(selected.span.usage.cacheRead),
                      write: formatCompactTokens(selected.span.usage.cacheWrite),
                      reasoning: formatCompactTokens(selected.span.usage.reasoning),
                    })}
                  </div>
                </div>
              </div>

              {selected.selections.length > 0 && (
                <div>
                  <div className="stat-label">{t("trace.sdetail.decisions")}</div>
                  {selected.selections.map((sel) => (
                    <div key={`${sel.attempt}:${sel.winnerSlot}`} className="stat-sub">
                      {t("trace.sdetail.attempt", {
                        attempt: sel.attempt || MISSING,
                        winner: sel.winnerSlot || MISSING,
                      })}
                      {sel.tieRule ? ` (${sel.tieRule})` : ""}
                    </div>
                  ))}
                </div>
              )}

              {selected.evaluations.length > 0 && (
                <div>
                  <div className="stat-label">{t("trace.sdetail.evaluations")}</div>
                  <div className="stack-sm mt-xs">
                    {selected.evaluations.map((ev) => (
                      <div key={`${ev.name}:${ev.time}`} className="detail-card">
                        <div className="mono">
                          {ev.name}: {ev.score !== null ? formatScore(ev.score) : (ev.label ?? MISSING)}
                        </div>
                        {ev.explanation && <div className="stat-sub">{ev.explanation}</div>}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {selected.logs.length > 0 && (
                <div>
                  <div className="stat-label">{t("trace.sdetail.logs")}</div>
                  <div className="stack-sm mt-xs">
                    {selected.logs.map((log) => (
                      <div key={log.id} className="detail-card">
                        <div className="mono detail-meta">
                          {formatDateTime(log.time)} · {log.eventName ?? log.severityText ?? "log"}
                        </div>
                        <pre className="mono detail-pre">
                          {typeof log.body === "string" ? log.body : JSON.stringify(log.body, null, 2)}
                        </pre>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div>
                <div className="stat-label">{t("trace.sdetail.attributes")}</div>
                <pre className="mono detail-pre">{JSON.stringify(selected.span.attributes, null, 2)}</pre>
              </div>
            </div>
          )}
        </div>
      </div>

      {(timeline.orphanLogs.length > 0 || timeline.orphanEvaluations.length > 0) && (
        <div className="panel">
          <div className="panel-header">
            <h2 className="panel-title">{t("trace.sdetail.orphans")}</h2>
          </div>
          <div className="stat-sub">
            {t("trace.sdetail.orphansDetail", {
              evaluations: timeline.orphanEvaluations.length,
              logs: timeline.orphanLogs.length,
            })}
          </div>
        </div>
      )}
    </>
  );
}
