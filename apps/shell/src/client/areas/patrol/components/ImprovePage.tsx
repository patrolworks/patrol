import { type FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { useSession } from "../../../session.tsx";
import { fetchImprove, type ImproveView, postImprove } from "../api.ts";
import { useT } from "../i18n/index.tsx";
import type { ProposalView } from "../types.ts";
import { ProposalDetail } from "./ProposalDetail.tsx";
import { RunStrip } from "./RunStrip.tsx";

function pickDefault(proposals: readonly ProposalView[]): string | null {
  return proposals.find((p) => p.decision === "pending")?.card ?? proposals[0]?.card ?? null;
}

export function ImprovePage({
  initialView,
  initialError = "",
  onOpenCard,
  onPendingCountChange,
}: {
  initialView?: ImproveView;
  initialError?: string;
  onOpenCard(cardId: string): void;
  onPendingCountChange?(count: number): void;
}) {
  const session = useSession();
  const { t } = useT();
  const [view, setView] = useState<ImproveView | null>(initialView ?? null);
  const [error, setError] = useState(initialError);
  const [loading, setLoading] = useState(!initialView && !initialError);
  const [selectedCard, setSelectedCard] = useState<string | null>(() =>
    initialView ? pickDefault(initialView.proposals) : null,
  );
  const [repo, setRepo] = useState(() => initialView?.repositories[0] ?? "");
  const [focus, setFocus] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [formError, setFormError] = useState("");

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      try {
        const next = await fetchImprove(signal);
        setView(next);
        setError("");
        onPendingCountChange?.(next.proposals.filter((p) => p.decision === "pending").length);
        setSelectedCard((current) =>
          current && next.proposals.some((p) => p.card === current) ? current : pickDefault(next.proposals),
        );
        setRepo((current) => (current && next.repositories.includes(current) ? current : (next.repositories[0] ?? "")));
      } catch (exc) {
        if (exc instanceof Error && exc.name === "AbortError") return;
        setError(exc instanceof Error ? exc.message : t("patrol.improvePage.error"));
      } finally {
        setLoading(false);
      }
    },
    [onPendingCountChange, t],
  );

  useEffect(() => {
    if (initialView || initialError) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load, initialView, initialError]);

  const hasActiveRun = Boolean(view?.runs.some((run) => run.state === "queued" || run.state === "running"));
  useEffect(() => {
    if (!hasActiveRun) return;
    const timer = setInterval(() => {
      void load();
    }, 5000);
    return () => clearInterval(timer);
  }, [hasActiveRun, load]);

  const proposals = view?.proposals ?? [];
  const pending = useMemo(() => proposals.filter((p) => p.decision === "pending"), [proposals]);
  const decided = useMemo(() => proposals.filter((p) => p.decision !== "pending"), [proposals]);
  const selected = proposals.find((p) => p.card === selectedCard) ?? pending[0] ?? decided[0] ?? null;
  const repositories = view?.repositories ?? [];
  const chosenRepo = repo || repositories[0] || "";

  const submitRun = async (event: FormEvent) => {
    event.preventDefault();
    if (!chosenRepo) return;
    setBusy(true);
    setNotice("");
    setFormError("");
    try {
      await postImprove(chosenRepo, focus.trim());
      setFocus("");
      setNotice(t("patrol.improvePage.queued"));
      await load();
    } catch (exc) {
      setFormError(exc instanceof Error ? exc.message : t("patrol.errors.invalid_request"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <header className="topbar">
        <div>
          <h1>{t("patrol.improvePage.title")}</h1>
          <div className="cell-sub">{t("patrol.improvePage.subtitle")}</div>
        </div>
        <span className="topbar-spacer" />
        <button type="button" onClick={() => void load()} disabled={loading}>
          {t("patrol.improvePage.refresh")}
        </button>
      </header>

      <main className="main-content">
        {session?.role === "operator" && repositories.length > 0 && (
          <section className="panel">
            <div className="panel-head">
              <h2>{t("patrol.improvePage.requestTitle")}</h2>
            </div>
            <div className="panel-body">
              <form className="improve-form" onSubmit={(event) => void submitRun(event)}>
                <label>
                  <span className="cell-sub">{t("patrol.improvePage.repo")}</span>
                  <select
                    value={chosenRepo}
                    onChange={(e) => setRepo(e.target.value)}
                    aria-label={t("patrol.improvePage.repo")}
                  >
                    {repositories.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="improve-focus-field">
                  <span className="cell-sub">{t("patrol.improvePage.focus")}</span>
                  <input
                    value={focus}
                    onChange={(e) => setFocus(e.target.value)}
                    placeholder={t("patrol.improvePage.focusPlaceholder")}
                    aria-label={t("patrol.improvePage.focus")}
                  />
                </label>
                <button type="submit" className="primary" disabled={busy || !chosenRepo}>
                  {busy ? t("patrol.improvePage.running") : t("patrol.improvePage.run")}
                </button>
              </form>
              {notice && <div className="callout good">{notice}</div>}
              {formError && (
                <div className="callout error" role="alert">
                  {formError}
                </div>
              )}
            </div>
          </section>
        )}

        {error && !view && (
          <div className="callout error" role="alert">
            <span>
              {t("patrol.improvePage.error")}: {error}
            </span>
            <button type="button" className="ghost" onClick={() => void load()}>
              {t("patrol.improvePage.retry")}
            </button>
          </div>
        )}

        {view && (
          <>
            <RunStrip runs={view.runs} onOpenCard={onOpenCard} />

            {proposals.length === 0 ? (
              <section className="panel">
                <div className="empty-state">
                  <strong>{t("patrol.improvePage.empty")}</strong>
                </div>
              </section>
            ) : (
              <div className="improve-split">
                <aside className="proposal-queue">
                  <section className="panel">
                    <div className="panel-head">
                      <h2>{t("patrol.improvePage.pending", { n: pending.length })}</h2>
                    </div>
                    <div className="panel-body">
                      {pending.length === 0 ? (
                        <div className="cell-sub">{t("patrol.improvePage.empty")}</div>
                      ) : (
                        <ul className="proposal-list">
                          {pending.map((item) => (
                            <li key={item.card}>
                              <button
                                type="button"
                                className={`proposal-item${selected?.card === item.card ? " selected" : ""}`}
                                aria-current={selected?.card === item.card ? "true" : undefined}
                                onClick={() => setSelectedCard(item.card)}
                              >
                                <div className="chip-row">
                                  <span className="card-id-code">{item.card}</span>
                                  <span className="cell-sub">{item.repo}</span>
                                </div>
                                <span className="cell-title">{item.title}</span>
                              </button>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </section>

                  <section className="panel">
                    <div className="panel-head">
                      <h2>{t("patrol.improvePage.decided", { n: decided.length })}</h2>
                    </div>
                    <div className="panel-body">
                      {decided.length === 0 ? (
                        <div className="cell-sub">{t("patrol.improvePage.empty")}</div>
                      ) : (
                        <ul className="proposal-list">
                          {decided.map((item) => (
                            <li key={item.card}>
                              <button
                                type="button"
                                className={`proposal-item${selected?.card === item.card ? " selected" : ""}`}
                                aria-current={selected?.card === item.card ? "true" : undefined}
                                onClick={() => setSelectedCard(item.card)}
                              >
                                <div className="chip-row">
                                  <span className="card-id-code">{item.card}</span>
                                  <span className={`badge ${item.decision === "started" ? "ok" : "neutral"}`}>
                                    {item.decision === "started"
                                      ? t("patrol.improvePage.decisionStarted")
                                      : t("patrol.improvePage.decisionDiscarded")}
                                  </span>
                                </div>
                                <span className="cell-title">{item.title}</span>
                              </button>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </section>
                </aside>

                <div className="proposal-detail-col">
                  {selected ? (
                    <ProposalDetail proposal={selected} onOpenCard={onOpenCard} onDecided={() => void load()} />
                  ) : (
                    <section className="panel">
                      <div className="empty-state">{t("patrol.improvePage.emptyDetail")}</div>
                    </section>
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </main>
    </>
  );
}
