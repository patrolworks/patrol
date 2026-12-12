import type { ImproveRunView } from "../api.ts";
import { stateTone } from "../format.ts";
import { useLabels, useT } from "../i18n/index.tsx";

export function RunStrip({ runs, onOpenCard }: { runs: readonly ImproveRunView[]; onOpenCard(cardId: string): void }) {
  const { t } = useT();
  const { formatEpoch, stateLabel } = useLabels();
  const recent = [...runs].sort((a, b) => b.createdAt - a.createdAt || b.id - a.id).slice(0, 10);

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>{t("patrol.improvePage.runs")}</h2>
        <span className="panel-meta num">{recent.length}</span>
      </div>
      <div className="panel-body">
        {recent.length === 0 ? (
          <div className="cell-sub">{t("patrol.improvePage.noRuns")}</div>
        ) : (
          <ul className="run-strip">
            {recent.map((run) => (
              <li key={run.id} className="run-chip">
                <div className="chip-row">
                  <span className="mono">{t("patrol.improvePage.runNumber", { id: run.id })}</span>
                  <span className={`badge ${stateTone(run.state)}`}>{stateLabel(run.state)}</span>
                </div>
                <div className="cell-sub">{run.repo}</div>
                <div className="chip-row">
                  <span className="cell-sub mono">{formatEpoch(run.createdAt)}</span>
                  {run.cardId && (
                    <button type="button" className="ghost" onClick={() => onOpenCard(run.cardId as string)}>
                      {t("patrol.improvePage.openCard", { card: run.cardId })}
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
