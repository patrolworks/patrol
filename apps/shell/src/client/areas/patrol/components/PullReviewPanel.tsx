import { useEffect, useState } from "react";
import { fetchPullReviews, type PullReviewItem } from "../api.ts";
import { stateTone } from "../format.ts";
import { useLabels, useT } from "../i18n/index.tsx";

/** "PR review": what each provider answered about the commit the card stands on. */
export function PullReviewPanel({ cardId }: { cardId: string }) {
  const { t } = useT();
  const { formatEpoch, stateLabel } = useLabels();
  const [rows, setRows] = useState<PullReviewItem[]>([]);
  useEffect(() => {
    const controller = new AbortController();
    fetchPullReviews(cardId, controller.signal)
      .then(setRows)
      .catch(() => setRows([]));
    return () => controller.abort();
  }, [cardId]);
  if (rows.length === 0) return null;
  return (
    <section className="panel" aria-label={t("patrol.review.title")}>
      <div className="panel-head">
        <h2>{t("patrol.review.title")}</h2>
      </div>
      <div className="panel-body">
        {rows.map((row) => (
          <div key={`${row.provider}-${row.headSha}`} className="inspector-block">
            <div className="metric-strip">
              <strong>{row.provider}</strong>
              <code>{row.headSha.slice(0, 7)}</code>
              <span className={`badge ${stateTone(row.state)}`}>{stateLabel(row.state)}</span>
              <span className="num">{formatEpoch(row.requestedAt)}</span>
            </div>
            {row.reason && <p className="panel-meta">{row.reason}</p>}
            {row.findings.length > 0 && (
              <ul>
                {row.findings.map((finding) => (
                  <li key={`${finding.location ?? ""}-${finding.summary}`}>
                    <span className="badge neutral">{finding.severity}</span>{" "}
                    {finding.location ? <code>{finding.location}</code> : null} {finding.summary}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </div>
    </section>
  );
}
