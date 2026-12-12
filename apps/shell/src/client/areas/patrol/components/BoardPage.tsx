import { type MouseEvent, useEffect, useMemo, useRef, useState } from "react";
import { Fields } from "../../../fields.tsx";
import { OperatorOnly } from "../../../session.tsx";
import { stateTone } from "../format.ts";
import { type Key, useLabels, useT } from "../i18n/index.tsx";
import type { CardSummary, WorkflowsView } from "../types.ts";
import { BoardStartAction, type StartPhase } from "./ActionBar.tsx";
import { NewCard } from "./NewCard.tsx";
import { canStartCard } from "./StartWorkflowControl.tsx";

type Category = "active" | "attention" | "done" | "parked";
const ACTIVE = new Set([
  "intent",
  "creating",
  "provisioning",
  "dispatch",
  "running",
  "collecting",
  "reviewing",
  "awaiting_ci",
  "accepted",
]);
const ATTENTION = new Set(["blocked", "awaiting_approval", "uncertain", "ready", "failed"]);
const PARKED = new Set(["idle", "cancelled", "discarded"]);
const CATEGORIES: readonly Category[] = ["attention", "active", "done", "parked"];
const LEGEND_STATES = [
  "idle",
  "dispatch",
  "running",
  "reviewing",
  "awaiting_ci",
  "awaiting_approval",
  "blocked",
  "uncertain",
  "ready",
  "failed",
  "done",
  "discarded",
] as const;

/** Every known state falls in exactly one category, so the four counts add up to the total. */
export function boardCategory(state: string): Category | null {
  if (ACTIVE.has(state)) return "active";
  if (ATTENTION.has(state)) return "attention";
  if (PARKED.has(state)) return "parked";
  return state === "done" ? "done" : null;
}

function isCategory(value: string | null): value is Category {
  return CATEGORIES.includes(value as Category);
}

/** The search and filter live in the URL, so a card opened from the board and Back keep them. */
function readUrlState(): { query: string; filter: Category | null } {
  if (typeof window === "undefined") return { query: "", filter: null };
  const params = new URLSearchParams(window.location.search);
  const filter = params.get("f");
  return { query: params.get("q") ?? "", filter: isCategory(filter) ? filter : null };
}

/** A plain click navigates in place; a modified click or a middle click keeps the browser's own link behaviour. */
function plainClick(event: MouseEvent, go: () => void) {
  if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)
    return;
  event.preventDefault();
  go();
}

export function BoardPage({
  cards,
  workflows,
  loading,
  error,
  updatedAt,
  pendingProposals = 0,
  partialError = false,
  onRefresh,
  onOpenLive,
  onOpenImprove,
  onOpenCard,
}: {
  cards: CardSummary[];
  workflows?: WorkflowsView | null;
  loading: boolean;
  error: string;
  updatedAt: number | null;
  pendingProposals?: number;
  /** A secondary fetch (workflows, proposals) failed while the cards loaded. */
  partialError?: boolean;
  onRefresh(): void;
  onOpenLive(): void;
  onOpenImprove?(): void;
  onOpenCard(cardId: string): void;
}) {
  const initial = useMemo(readUrlState, []);
  const [query, setQuery] = useState(initial.query);
  const [filter, setFilter] = useState<Category | null>(initial.filter);
  const { t, locale } = useT();
  const { formatEpoch, stageLabel, stateLabel, format } = useLabels();
  const search = useRef<HTMLInputElement>(null);
  const [notices, setNotices] = useState<{ card: string; phase: StartPhase; detail: string | null }[]>([]);
  const onStatus = (card: string, phase: StartPhase, detail: string | null) =>
    setNotices((all) => [...all.filter((n) => n.card !== card), { card, phase, detail }]);

  // A started card's notice fades after a few seconds; a failure stays until it is dismissed.
  useEffect(() => {
    const done = notices.filter((n) => n.phase === "started");
    if (done.length === 0) return;
    const timer = window.setTimeout(() => setNotices((all) => all.filter((n) => n.phase !== "started")), 6000);
    return () => window.clearTimeout(timer);
  }, [notices]);

  useEffect(() => {
    const params = new URLSearchParams();
    if (query.trim()) params.set("q", query);
    if (filter) params.set("f", filter);
    const qs = params.toString();
    window.history.replaceState(null, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
  }, [query, filter]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return;
      if (target && (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))) return;
      event.preventDefault();
      search.current?.focus();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const counts = useMemo(() => {
    const by: Record<Category, number> = { active: 0, attention: 0, done: 0, parked: 0 };
    for (const card of cards) {
      const category = boardCategory(card.state);
      if (category) by[category] += 1;
    }
    return by;
  }, [cards]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const order = { attention: 0, active: 1, parked: 2, done: 3 };
    return cards
      .filter((c) => {
        if (filter !== null && boardCategory(c.state) !== filter) return false;
        if (!q) return true;
        return (
          c.card.toLowerCase().includes(q) ||
          c.repo.toLowerCase().includes(q) ||
          c.title.toLowerCase().includes(q) ||
          String(c.issue ?? "").includes(q) ||
          c.reason.toLowerCase().includes(q) ||
          (c.workflow ?? "").toLowerCase().includes(q) ||
          stageLabel(c.stage).toLowerCase().includes(q) ||
          stateLabel(c.state).toLowerCase().includes(q)
        );
      })
      .sort(
        (a, b) =>
          order[boardCategory(a.state) ?? "parked"] - order[boardCategory(b.state) ?? "parked"] ||
          b.updatedAt - a.updatedAt ||
          a.card.localeCompare(b.card),
      );
  }, [cards, filter, query, stateLabel, stageLabel]);

  const ago = useMemo(() => new Intl.RelativeTimeFormat(locale, { numeric: "auto", style: "short" }), [locale]);
  const age = (seconds: number) => {
    const delta = seconds - Date.now() / 1000;
    for (const [unit, size] of [
      ["day", 86400],
      ["hour", 3600],
      ["minute", 60],
    ] as const)
      if (Math.abs(delta) >= size) return ago.format(Math.round(delta / size), unit);
    return ago.format(Math.round(delta), "second");
  };

  const tiles: readonly { key: Category; label: Key; sub: Key }[] = [
    { key: "attention", label: "patrol.board.attention", sub: "patrol.board.attentionSub" },
    { key: "active", label: "patrol.board.active", sub: "patrol.board.activeSub" },
    { key: "done", label: "patrol.board.delivered", sub: "patrol.board.deliveredSub" },
    { key: "parked", label: "patrol.board.parked", sub: "patrol.board.parkedSub" },
  ];

  return (
    <div className="board page">
      <header className="page-head">
        <h1>{t("patrol.board.title")}</h1>
        <span className="topbar-spacer" />
        <span className="board-freshness" role="status">
          {loading
            ? t("patrol.board.refreshing")
            : updatedAt
              ? t("patrol.board.updatedAt", { time: format.dateTime(new Date(updatedAt)) })
              : t("patrol.board.noUpdate")}
        </span>
        <button type="button" onClick={onRefresh} disabled={loading}>
          {t("patrol.board.refresh")}
        </button>
        <button type="button" onClick={onOpenLive}>
          {t("patrol.board.openLive")}
        </button>
      </header>

      <div className="main-content">
        <OperatorOnly>
          <NewCard repos={[...new Set(cards.map((card) => card.repo))]} onCreated={onRefresh} />
        </OperatorOnly>
        {error && (
          <div className="callout error" role="alert">
            {updatedAt ? t("patrol.board.refreshFailed") : t("patrol.board.loadFailed")}{" "}
            <button type="button" onClick={onRefresh}>
              {t("patrol.board.retry")}
            </button>
          </div>
        )}
        {partialError && !error && (
          <div className="callout warning" role="status">
            {t("patrol.board.partialFailed")}{" "}
            <button type="button" onClick={onRefresh}>
              {t("patrol.board.retry")}
            </button>
          </div>
        )}
        {pendingProposals > 0 && onOpenImprove && (
          <div className="callout board-notice">
            <span>
              {pendingProposals === 1
                ? t("patrol.board.pendingProposalsOne")
                : t("patrol.board.pendingProposalsMany", { n: pendingProposals })}
            </span>
            <button type="button" className="ghost" onClick={onOpenImprove}>
              {t("patrol.board.reviewProposals")}
            </button>
          </div>
        )}

        {notices.length > 0 && (
          <div className="board-notices" role="status">
            {notices.map((n) => (
              <div
                key={n.card}
                className={`callout ${n.phase === "failed" ? "error" : n.phase === "started" ? "good" : ""}`}
              >
                <span>
                  {t(`patrol.board.notice.${n.phase}` as Key, { card: n.card })}
                  {n.phase === "failed" && n.detail ? <span className="cell-sub"> {n.detail}</span> : null}
                </span>
                {n.phase !== "starting" && (
                  <button
                    type="button"
                    className="ghost"
                    onClick={() => setNotices((all) => all.filter((x) => x.card !== n.card))}
                  >
                    {t("patrol.board.dismiss")}
                  </button>
                )}
              </div>
            ))}
          </div>
        )}

        <section className="kpi-grid cols-4 board-tiles" aria-label={t("patrol.board.summaryLabel")}>
          {tiles.map((tile) => (
            <button
              key={tile.key}
              type="button"
              className={`metric-card board-tile${tile.key === "attention" ? " emphasis" : ""}${tile.key === "attention" && counts.attention > 0 ? " has-items" : ""}${filter === tile.key ? " active" : ""}`}
              aria-pressed={filter === tile.key}
              onClick={() => setFilter(filter === tile.key ? null : tile.key)}
            >
              <span className="metric-label">{t(tile.label)}</span>
              <span className="metric-value">{updatedAt ? counts[tile.key] : "—"}</span>
              <span className="metric-sub">{t(tile.sub)}</span>
            </button>
          ))}
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2>{t("patrol.board.queue")}</h2>
            {updatedAt && (
              <span className="panel-meta">
                {t("patrol.board.showing", { shown: visible.length, total: cards.length })}
              </span>
            )}
          </div>

          <div className="panel-body">
            <div className="filter-row">
              <input
                ref={search}
                type="search"
                className="search-input"
                placeholder={t("patrol.board.filterPlaceholder")}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                aria-label={t("patrol.board.filterLabel")}
                aria-keyshortcuts="/"
              />
              {(filter !== null || query.trim() !== "") && (
                <button
                  type="button"
                  className="ghost"
                  onClick={() => {
                    setQuery("");
                    setFilter(null);
                  }}
                >
                  {t("patrol.board.clearFilters")}
                </button>
              )}
            </div>
            {loading && updatedAt === null ? (
              <div className="empty-state">{t("patrol.board.loading")}</div>
            ) : error && updatedAt === null ? null : visible.length === 0 ? (
              <div className="empty-state">
                <strong>{t("patrol.board.emptyTitle")}</strong>
                <span>{cards.length === 0 ? t("patrol.board.emptyClean") : t("patrol.board.emptyFiltered")}</span>
              </div>
            ) : (
              <div className="table-scroll">
                <table className="data-table board-table">
                  <thead>
                    <tr>
                      <th>{t("patrol.board.columnTitle")}</th>
                      <th>{t("patrol.board.columnOrigin")}</th>
                      <th>{t("patrol.board.columnStage")}</th>
                      <th>{t("patrol.board.columnState")}</th>
                      <th>{t("patrol.board.columnUpdated")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((card) => {
                      const href = `/patrol/cards/${encodeURIComponent(card.card)}`;
                      const open = (event: MouseEvent) => plainClick(event, () => onOpenCard(card.card));
                      return (
                        <tr
                          key={card.card}
                          className={boardCategory(card.state) === "attention" ? "needs-you" : undefined}
                        >
                          <td data-col="title" data-label={t("patrol.board.columnTitle")}>
                            <a
                              className="cell-title board-title-link"
                              href={href}
                              onClick={open}
                              aria-label={t("patrol.board.open", {
                                card: card.card,
                                title: card.title || t("patrol.board.untitled"),
                              })}
                            >
                              {card.title || `(${t("patrol.board.untitled")})`}
                            </a>
                            <div className="cell-sub">
                              <Fields items={[card.card, card.reason ?? null]} />
                            </div>
                          </td>
                          <td data-col="origin" data-label={t("patrol.board.columnOrigin")}>
                            <div>{card.repo}</div>
                            <div className="cell-sub">
                              <Fields
                                items={[
                                  card.issue != null ? `#${card.issue}` : t("patrol.board.nativeIssue"),
                                  card.native?.sync ?? null,
                                ]}
                              />
                            </div>
                          </td>
                          <td data-col="stage" data-label={t("patrol.board.columnStage")}>
                            <div className="board-stage-cell">
                              <span className="badge">{stageLabel(card.stage)}</span>
                              {card.workflow && (
                                <a
                                  className="workflow-link"
                                  href={`/patrol/workflows/${encodeURIComponent(card.workflow)}`}
                                >
                                  {card.workflow}
                                </a>
                              )}
                            </div>
                            {canStartCard(card) && (
                              <OperatorOnly>
                                <BoardStartAction
                                  cardId={card.card}
                                  workflows={workflows ?? null}
                                  onStatus={onStatus}
                                  onHandled={onRefresh}
                                />
                              </OperatorOnly>
                            )}
                          </td>
                          <td data-col="state" data-label={t("patrol.board.columnState")}>
                            <span className={`badge ${stateTone(card.state)}`}>{stateLabel(card.state)}</span>
                          </td>
                          <td data-col="updated" data-label={t("patrol.board.columnUpdated")}>
                            <time
                              dateTime={new Date(card.updatedAt * 1000).toISOString()}
                              title={formatEpoch(card.updatedAt)}
                            >
                              {age(card.updatedAt)}
                            </time>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            <details className="board-legend">
              <summary>{t("patrol.board.legend")}</summary>
              <ul>
                {LEGEND_STATES.map((state) => (
                  <li key={state}>
                    <span className={`badge ${stateTone(state)}`}>{stateLabel(state)}</span>{" "}
                    {t(`patrol.board.legend.${state}` as Key)}
                  </li>
                ))}
              </ul>
            </details>
          </div>
        </section>
      </div>
    </div>
  );
}
