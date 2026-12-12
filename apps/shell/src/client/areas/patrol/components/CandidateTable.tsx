import { useEffect, useState } from "react";
import { fetchArtifact } from "../api.ts";
import { recipeComparison, scoreKey, scoreRows, verdictSummary } from "../compare.ts";
import { stateTone } from "../format.ts";
import { type Key, useLabels, useT } from "../i18n/index.tsx";
import { createRequestGuard } from "../request-guard.ts";
import type { Round } from "../types.ts";
import { ArtifactComparePanel } from "./ArtifactComparePanel.tsx";

const VIEWABLE_ARTIFACTS = new Set(["spec", "plan", "build-report", "patch"]);

export function CandidateTable({
  round,
  compareRequest,
  onInspectSlot,
}: {
  round: Round;
  compareRequest?: { slot: string; key: number } | null;
  onInspectSlot?(slot: string): void;
}) {
  const { t } = useT();
  const { formatDuration, formatTokens, formatUsd, stateLabel } = useLabels();
  const [artifactTitle, setArtifactTitle] = useState("");
  const [artifactBody, setArtifactBody] = useState("");
  const [showDiff, setShowDiff] = useState(false);
  const [artifactGuard] = useState(createRequestGuard);
  const roundKey = `${round.generation}-${round.attempt}-${round.candidates.map((c) => c.run.executionId).join(",")}`;

  useEffect(() => {
    if (!roundKey) return;
    artifactGuard.cancel();
    setArtifactTitle("");
    setArtifactBody("");
    return () => artifactGuard.cancel();
  }, [artifactGuard, roundKey]);

  useEffect(() => {
    if (compareRequest) setShowDiff(true);
  }, [compareRequest]);

  const rows = scoreRows(round);
  const recipe = recipeComparison(round, {
    memory: t("patrol.detail.input.memory"),
    codebase: t("patrol.detail.input.codebase"),
    repo: t("patrol.detail.input.repo"),
    contextOn: t("patrol.detail.contextOn"),
    contextOff: t("patrol.detail.contextOff"),
    memoryOn: t("patrol.detail.memoryOn"),
    memoryOff: t("patrol.detail.memoryOff"),
    defaultEffort: t("patrol.detail.defaultEffort"),
  });
  const summary = verdictSummary(round);

  const comparableCount = round.candidates.filter((c) =>
    c.run.artifacts.some((kind) => VIEWABLE_ARTIFACTS.has(kind)),
  ).length;

  function closeArtifact() {
    artifactGuard.cancel();
    setArtifactBody("");
  }

  async function openArtifact(slot: string, executionId: string, kind: string) {
    const req = artifactGuard.begin();
    setArtifactTitle(t("patrol.candidate.open", { slot, kind }));
    try {
      const text = await fetchArtifact(executionId, kind, req.signal);
      if (!req.isCurrent()) return;
      setArtifactBody(text);
    } catch {
      if (!req.isCurrent()) return;
      setArtifactBody(t("patrol.detail.artifactFailed"));
    }
  }

  const maxScore = Math.max(5, ...rows.flatMap((row) => row.cells.map((cell) => cell?.score ?? 0)));

  const verdictTone =
    round.verdict.winner != null ? "verdict decided" : round.verdict.kind === "none" ? "verdict failed" : "verdict";

  return (
    <>
      <div className={verdictTone}>
        <div className="verdict-main">{round.verdict.text}</div>
        {(summary.margin != null || summary.decisiveLabels.length > 0) && (
          <div className="chip-row">
            {summary.margin != null && summary.margin > 0 && (
              <span className="badge ok num">
                {t("patrol.candidate.points", { pts: String(summary.margin).replace(".", ",") })}
              </span>
            )}
            {summary.decisiveLabels.map((label) => (
              <span key={label} className="badge accent">
                {t(label as Key)}
              </span>
            ))}
          </div>
        )}
      </div>

      {round.invalidated && (
        <div className="callout warning">
          <span>{t("patrol.candidate.invalidated", { reason: round.invalidated })}</span>
        </div>
      )}

      {comparableCount >= 2 && (
        <div className="compare-bar">
          <button type="button" onClick={() => setShowDiff((open) => !open)}>
            {showDiff ? t("patrol.candidate.hideDiff") : t("patrol.candidate.showDiff")}
          </button>
        </div>
      )}

      {showDiff && (
        <ArtifactComparePanel
          key={roundKey}
          round={round}
          {...(compareRequest ? { initialLeftSlot: compareRequest.slot, initialRequestKey: compareRequest.key } : {})}
          onClose={() => setShowDiff(false)}
        />
      )}

      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>{t("patrol.candidate.criterion")}</th>
              {round.candidates.map((c) => (
                <th key={c.slot} className={c.winner ? "col-winner" : undefined}>
                  <div className="cand-head">
                    {onInspectSlot ? (
                      <button type="button" className="ghost" onClick={() => onInspectSlot(c.slot)}>
                        {t("patrol.candidate.name", { slot: c.slot })}
                      </button>
                    ) : (
                      <span>{t("patrol.candidate.name", { slot: c.slot })}</span>
                    )}
                    {c.winner ? (
                      <span className="badge ok">{t("patrol.candidate.winner")}</span>
                    ) : c.eligible === false ? (
                      <span className="badge error">{t("patrol.candidate.eliminated")}</span>
                    ) : null}
                  </div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {(recipe.hasDetails || round.candidates.length > 1) && (
              <>
                <tr>
                  <th>
                    {t("patrol.candidate.recipe")}
                    {(recipe.varies.harness || recipe.varies.model) && (
                      <span className="badge accent">{t("patrol.candidate.varied")}</span>
                    )}
                  </th>
                  {recipe.entries.map((entry, idx) => (
                    <td key={entry.slot} className={round.candidates[idx]?.winner ? "col-winner" : undefined}>
                      <div className="cell-title">{entry.harness}</div>
                      <div className="cell-sub">{entry.model}</div>
                    </td>
                  ))}
                </tr>
                <tr>
                  <th>
                    {t("patrol.detail.profileSkill")}
                    {recipe.varies.profile && <span className="badge accent">{t("patrol.candidate.varied")}</span>}
                  </th>
                  {recipe.entries.map((entry, idx) => (
                    <td key={entry.slot} className={round.candidates[idx]?.winner ? "col-winner" : undefined}>
                      <span>{entry.profileName}</span>
                      {entry.profileHash !== "—" && <div className="cell-sub mono">{entry.profileHash}</div>}
                    </td>
                  ))}
                </tr>
                <tr>
                  <th>
                    {t("patrol.detail.context")}
                    {recipe.varies.context && <span className="badge accent">{t("patrol.candidate.varied")}</span>}
                  </th>
                  {recipe.entries.map((entry, idx) => (
                    <td key={entry.slot} className={round.candidates[idx]?.winner ? "col-winner" : undefined}>
                      <span
                        className={`badge ${entry.context !== t("patrol.detail.contextOff") && entry.context !== "—" ? "ok" : "neutral"}`}
                      >
                        {entry.context}
                      </span>
                    </td>
                  ))}
                </tr>
                <tr>
                  <th>
                    {t("patrol.candidate.effortMemory")}
                    {(recipe.varies.effort || recipe.varies.memory || recipe.varies.inputs) && (
                      <span className="badge accent">{t("patrol.candidate.varied")}</span>
                    )}
                  </th>
                  {recipe.entries.map((entry, idx) => (
                    <td key={entry.slot} className={round.candidates[idx]?.winner ? "col-winner" : undefined}>
                      <div className="metric-strip">
                        <span className="badge neutral">{entry.effort}</span>
                        <span className={`badge ${entry.memory === t("patrol.detail.memoryOn") ? "ok" : "neutral"}`}>
                          {entry.memory}
                        </span>
                        {entry.inputsLabel !== "—" && <span className="cell-sub">{entry.inputsLabel}</span>}
                      </div>
                    </td>
                  ))}
                </tr>
              </>
            )}

            <tr>
              <th>{t("patrol.candidate.run")}</th>
              {round.candidates.map((c) => (
                <td key={c.slot} className={c.winner ? "col-winner" : undefined}>
                  <div className="cell-title">
                    {c.run.harness} / {c.run.model}
                  </div>
                  <div className="metric-strip num">
                    <span className={`badge ${stateTone(c.run.state)}`}>{stateLabel(c.run.state)}</span>
                    <span>{formatDuration(c.run.seconds)}</span>
                    <span>{formatTokens(c.run.tokens)} tok</span>
                    <span>{formatUsd(c.run.costUsd)}</span>
                  </div>
                  {c.earlier.length > 0 && (
                    <details className="retry-list">
                      <summary>{t("patrol.candidate.earlierAttempts", { count: c.earlier.length })}</summary>
                      {c.earlier.map((prev) => (
                        <div key={prev.executionId}>
                          {t("patrol.candidate.earlierRetry", {
                            retry: prev.infraRetry,
                            harness: prev.harness,
                            model: prev.model,
                            state: stateLabel(prev.state),
                            duration: formatDuration(prev.seconds),
                          })}
                        </div>
                      ))}
                    </details>
                  )}
                </td>
              ))}
            </tr>
            <tr>
              <th>{t("patrol.candidate.reviewer")}</th>
              {round.candidates.map((c) => (
                <td key={c.slot} className={c.winner ? "col-winner" : undefined}>
                  {c.review ? (
                    <>
                      <div className="cell-title">
                        {c.review.harness} / {c.review.model}
                      </div>
                      <div className="metric-strip num">
                        <span className={`badge ${stateTone(c.review.state)}`}>{stateLabel(c.review.state)}</span>
                        <span>{formatDuration(c.review.seconds)}</span>
                        <span>{formatTokens(c.review.tokens)} tok</span>
                        <span>{formatUsd(c.review.costUsd)}</span>
                      </div>
                    </>
                  ) : (
                    <span className="cell-sub">{t("patrol.candidate.noInfo")}</span>
                  )}
                </td>
              ))}
            </tr>
            <tr>
              <th>{t("patrol.candidate.delivery")}</th>
              {round.candidates.map((c) => {
                const items = c.run.artifacts.filter((kind) => VIEWABLE_ARTIFACTS.has(kind));
                return (
                  <td key={c.slot} className={c.winner ? "col-winner" : undefined}>
                    {items.length > 0 ? (
                      <div className="artifact-actions">
                        {items.map((kind) => (
                          <button
                            type="button"
                            key={kind}
                            onClick={() => void openArtifact(c.slot, c.run.executionId, kind)}
                          >
                            {kind}
                          </button>
                        ))}
                      </div>
                    ) : (
                      <span className="cell-sub">{t("patrol.candidate.noArtifacts")}</span>
                    )}
                  </td>
                );
              })}
            </tr>
            <tr>
              <th>{t("patrol.candidate.review")}</th>
              {round.candidates.map((c) => (
                <td key={c.slot} className={c.winner ? "col-winner" : undefined}>
                  <div>{c.review?.summary ?? t("patrol.candidate.noInfo")}</div>
                  {c.review && c.review.findings.length > 0 && (
                    <div className="finding-list">
                      {c.review.findings.map((f) => (
                        <div className="finding-item" key={`${f.severity}-${f.category}-${f.summary}-${f.location}`}>
                          <span
                            className={`badge ${f.severity === "blocking" ? "error" : f.severity === "major" ? "warn" : "neutral"}`}
                          >
                            {f.severity}
                          </span>{" "}
                          {f.summary} {f.location ? <code>{f.location}</code> : null}
                        </div>
                      ))}
                    </div>
                  )}
                </td>
              ))}
            </tr>
            {rows.map((row) => (
              <tr key={row.category}>
                <th>
                  {scoreKey(row.category) ? t(scoreKey(row.category) as Key) : row.category}
                  {row.differs ? <span className="badge accent">{t("patrol.candidate.differential")}</span> : null}
                </th>
                {round.candidates.map((c) => {
                  const score = c.review?.scores.find((s) => s.category === row.category);
                  const pct = score ? Math.max(4, Math.min(100, Math.round((score.score / maxScore) * 100))) : 0;
                  return (
                    <td key={c.slot} className={c.winner ? "col-winner" : undefined}>
                      {score ? (
                        <details>
                          <summary className="score-summary num">
                            <span>{score.score}</span>
                            <svg className="score-bar-track" viewBox="0 0 100 6" aria-hidden="true">
                              <rect
                                className={c.winner ? "score-bar-fill winner" : "score-bar-fill"}
                                width={pct}
                                height="6"
                                rx="3"
                              />
                            </svg>
                          </summary>
                          <div className="cell-sub">{score.evidence}</div>
                        </details>
                      ) : (
                        <span className="cell-sub">{t("patrol.candidate.noInfo")}</span>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
            <tr>
              <th>{t("patrol.candidate.total")}</th>
              {round.candidates.map((c) => (
                <td key={c.slot} className={`mono num${c.winner ? " col-winner" : ""}`}>
                  {round.verdict.kind === "pending"
                    ? t("patrol.candidate.noInfo")
                    : (c.total ?? t("patrol.candidate.noInfo"))}
                </td>
              ))}
            </tr>
          </tbody>
        </table>
      </div>
      {artifactBody && (
        <div className="snippet">
          <div className="snippet-head">
            <span>{artifactTitle}</span>
            <button type="button" onClick={closeArtifact}>
              {t("patrol.common.close")}
            </button>
          </div>
          <pre>{artifactBody}</pre>
        </div>
      )}
    </>
  );
}
