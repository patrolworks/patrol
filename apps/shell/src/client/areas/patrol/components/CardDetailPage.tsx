import { useEffect, useRef, useState } from "react";
import { useModuleActive } from "../../../modules.tsx";
import { OperatorOnly } from "../../../session.tsx";
import { latestDecided } from "../compare.ts";
import { stateTone } from "../format.ts";
import { useLabels, useT } from "../i18n/index.tsx";
import type { CardView, WorkflowsView } from "../types.ts";
import { ActionBar } from "./ActionBar.tsx";
import { CandidateTable } from "./CandidateTable.tsx";
import { type GraphDepth, type GraphNode, LifecycleGraph, layout } from "./LifecycleGraph.tsx";
import { NodeInspector } from "./NodeInspector.tsx";
import { PullReviewPanel } from "./PullReviewPanel.tsx";

type UrlState = {
  phase: string | null;
  round: number | null;
  node: string | null;
  depth: GraphDepth;
};

function readUrlState(): UrlState {
  if (typeof window === "undefined") return { phase: null, round: null, node: null, depth: "compact" };
  const params = new URLSearchParams(window.location.search);
  const rawRound = params.get("round");
  const roundNum = rawRound != null && /^\d+$/.test(rawRound) ? Number(rawRound) : null;
  const depth = params.get("depth") === "recipe" ? "recipe" : "compact";
  return {
    phase: params.get("phase"),
    round: roundNum,
    node: params.get("node"),
    depth,
  };
}

function traceSessionPath(raw: string | null | undefined): string | null {
  if (!raw) return null;
  if (raw.startsWith("/trace/sessions/")) return raw;
  try {
    const parsed = new URL(raw);
    if (parsed.pathname.startsWith("/sessions/")) return `/trace${parsed.pathname}`;
  } catch {}
  return null;
}

export function resolveInitialPhase(view: CardView | null, cardId: string): string | null {
  if (!view || view.summary.card !== cardId) return null;
  return latestDecided(view) ?? [...view.stages].reverse().find((s) => s.rounds.length > 0)?.phase ?? "Spec";
}

export function CardDetailPage({
  cardId,
  view: rawView,
  workflows,
  error,
  onRefresh,
  onBack,
}: {
  cardId: string;
  view: CardView | null;
  workflows?: WorkflowsView | null;
  error: string;
  onRefresh?(): void;
  onBack(): void;
}) {
  const { t } = useT();
  const { stateLabel } = useLabels();
  const traceActive = useModuleActive("tracepatrol");
  const view = rawView?.summary.card === cardId ? rawView : null;
  const cardWorkflow = view?.workflow || view?.summary.workflow || "";
  const tracePath = traceActive ? traceSessionPath(view?.traceUrl) : null;
  const initial = useRef<UrlState>(readUrlState());
  const [selectedPhase, setSelectedPhase] = useState<string>(initial.current.phase ?? "Spec");
  const [roundIndex, setRoundIndex] = useState<number>(initial.current.round ?? 0);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(initial.current.node);
  const [depth, setDepth] = useState<GraphDepth>(initial.current.depth);
  const [compareRequest, setCompareRequest] = useState<{ slot: string; key: number } | null>(null);
  const initializedCardRef = useRef<string | null>(null);

  useEffect(() => {
    if (!view || initializedCardRef.current === cardId) return;
    initializedCardRef.current = cardId;
    if (!initial.current.phase) {
      const autoPhase = resolveInitialPhase(view, cardId);
      if (autoPhase) setSelectedPhase(autoPhase);
    }
  }, [cardId, view]);

  const stage = view?.stages.find((s) => s.phase === selectedPhase) ?? view?.stages[0] ?? null;
  const stagePhase = stage?.phase ?? null;
  const roundCount = stage?.rounds.length ?? 0;

  useEffect(() => {
    if (!stagePhase) return;
    setRoundIndex((prev) => {
      if (roundCount === 0) return 0;
      if (initial.current.round != null && prev < roundCount) return prev;
      return roundCount - 1;
    });
  }, [stagePhase, roundCount]);

  useEffect(() => {
    if (typeof window === "undefined" || !view) return;
    const params = new URLSearchParams(window.location.search);
    params.set("phase", selectedPhase);
    params.set("round", String(roundIndex));
    if (selectedNodeId) params.set("node", selectedNodeId);
    else params.delete("node");
    if (depth === "recipe") params.set("depth", "recipe");
    else params.delete("depth");
    const nextSearch = params.toString();
    const nextUrl = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ""}`;
    if (`${window.location.pathname}${window.location.search}` !== nextUrl) {
      window.history.replaceState(null, "", nextUrl);
    }
  }, [view, selectedPhase, roundIndex, selectedNodeId, depth]);

  const round = stage?.rounds[roundIndex] ?? null;
  const selectedRound = round ? { phase: selectedPhase, round } : null;
  const graph = view ? layout(view, depth, selectedRound) : null;
  function selectPhase(phase: string) {
    if (phase === selectedPhase) return;
    initial.current.round = null;
    const next = view?.stages.find((item) => item.phase === phase);
    setRoundIndex(Math.max(0, (next?.rounds.length ?? 1) - 1));
    setSelectedPhase(phase);
  }
  const rawNode = graph && selectedNodeId ? (graph.nodes.find((n) => n.id === selectedNodeId) ?? null) : null;
  const fallbackCand =
    !rawNode && selectedNodeId && round
      ? round.candidates.find((c) => `${selectedPhase}-${c.slot}` === selectedNodeId)
      : undefined;
  const selectedNode: GraphNode | null =
    rawNode ??
    (fallbackCand
      ? {
          id: `${selectedPhase}-${fallbackCand.slot}`,
          kind: "candidate",
          x: 0,
          y: 0,
          width: 134,
          height: 62,
          title: `${selectedPhase} · ${fallbackCand.slot}`,
          detail: fallbackCand.winner
            ? t("patrol.common.winner")
            : fallbackCand.eligible === false
              ? t("patrol.common.eliminated")
              : fallbackCand.run.state,
          phase: selectedPhase,
          slot: fallbackCand.slot,
          tone: fallbackCand.winner ? "winner" : fallbackCand.eligible === false ? "eliminated" : "idle",
          stepOrder: 0,
        }
      : null);
  const inspectorRound = selectedNode?.phase === selectedPhase ? round : null;

  return (
    <>
      <header className="topbar">
        <button type="button" className="ghost" onClick={onBack}>
          {t("patrol.nav.back")}
        </button>
        <span className="card-id-code">{cardId}</span>
        {view && (
          <>
            <h1>{view.summary.title || cardId}</h1>
            <span className="topbar-spacer" />
            <span className={`badge ${stateTone(view.summary.state)}`}>{stateLabel(view.summary.state)}</span>
          </>
        )}
      </header>

      <main className="main-content">
        {view && (
          <OperatorOnly>
            <ActionBar cardId={cardId} state={view.summary.state} workflows={workflows ?? null} />
          </OperatorOnly>
        )}
        {error && (
          <div className="callout error">
            <span>{error}</span>
            {onRefresh && (
              <button type="button" onClick={onRefresh}>
                {t("patrol.card.retry")}
              </button>
            )}
          </div>
        )}

        {!view && !error && (
          <section className="panel" aria-busy="true" aria-label={t("patrol.card.loadingDetails", { card: cardId })}>
            <div className="panel-body">
              <div className="skeleton-block" />
              <div className="skeleton-block" />
            </div>
          </section>
        )}

        {view && (
          <>
            <div className="callout">
              <div className="metric-strip">
                <strong>{view.summary.repo}</strong>
                <span className="badge neutral">
                  {view.summary.issue != null ? `#${view.summary.issue}` : t("patrol.board.nativeIssue")}
                </span>
                {cardWorkflow && (
                  <a
                    className="badge neutral workflow-badge"
                    href={`/patrol/workflows/${encodeURIComponent(cardWorkflow)}`}
                  >
                    {t("patrol.workflow.badge", { name: cardWorkflow })}
                  </a>
                )}
                {view.summary.native?.url && (
                  <a href={view.summary.native.url} target="_blank" rel="noreferrer">
                    {t("patrol.card.remoteIssue")}
                  </a>
                )}
                {tracePath && <a href={tracePath}>{t("patrol.card.traceSession")}</a>}
                {view.pr && (
                  <>
                    {view.pr.branch ? (
                      <code>{view.pr.branch}</code>
                    ) : view.pr.url ? (
                      <a href={view.pr.url} target="_blank" rel="noreferrer">
                        {t("patrol.card.prNumber", { number: view.pr.number })}
                      </a>
                    ) : (
                      <span>{t("patrol.card.prNumber", { number: view.pr.number })}</span>
                    )}
                    <span className={`badge ${stateTone(view.pr.status)}`}>{stateLabel(view.pr.status)}</span>
                    {view.pr.checks && (
                      <span className={`badge ${stateTone(view.pr.checks)}`}>
                        {t("patrol.card.checks", { state: stateLabel(view.pr.checks) })}
                      </span>
                    )}
                  </>
                )}
              </div>
              {view.deploy.status !== "none" && (
                <span className={`badge ${stateTone(view.deploy.status)}`}>
                  {t("patrol.card.deployStatus", { state: stateLabel(view.deploy.status) })}
                </span>
              )}
            </div>

            {view.deploy.message && (
              <div
                className={`callout ${stateTone(view.deploy.status) === "error" ? "error" : stateTone(view.deploy.status) === "ok" ? "good" : ""}`}
              >
                <span>{view.deploy.message}</span>
              </div>
            )}

            {view.pr && <PullReviewPanel cardId={cardId} />}

            <section className="panel">
              <div className="panel-head">
                <h2>{t("patrol.card.pipeline")}</h2>
                <span className="panel-meta">{t("patrol.card.selectStage")}</span>
              </div>
              <div className="panel-body">
                <div className={selectedNode ? "workbench-split" : undefined}>
                  <LifecycleGraph
                    view={view}
                    selectedNodeId={selectedNodeId}
                    depth={depth}
                    selectedRound={selectedRound}
                    onDepthChange={setDepth}
                    onSelect={selectPhase}
                    onSelectNode={(node) => setSelectedNodeId((prev) => (prev === node.id ? null : node.id))}
                  />
                  {selectedNode && (
                    <NodeInspector
                      key={`${selectedNode.id}-${inspectorRound ? `${inspectorRound.generation}-${inspectorRound.attempt}` : "latest"}`}
                      node={selectedNode}
                      view={view}
                      selectedRound={inspectorRound}
                      onClose={() => setSelectedNodeId(null)}
                      onCompareArtifacts={(phase, slot) => {
                        selectPhase(phase);
                        setCompareRequest((prev) => ({ slot, key: (prev?.key ?? 0) + 1 }));
                      }}
                    />
                  )}
                </div>
              </div>
            </section>

            <section className="panel">
              <div className="panel-head">
                <h2>{t("patrol.card.compareCandidates")}</h2>
                <div className="topbar-group">
                  {view.stages.map((s) => (
                    <button
                      key={s.phase}
                      type="button"
                      className={`scope-chip${selectedPhase === s.phase ? " active" : ""}`}
                      onClick={() => selectPhase(s.phase)}
                    >
                      {t("patrol.card.stageCount", { phase: s.phase, count: s.rounds.length })}
                    </button>
                  ))}
                </div>
              </div>
              <div className="panel-body">
                {stage && stage.rounds.length > 1 && (
                  <div className="round-tabs">
                    <span className="panel-meta">{t("patrol.card.round")}</span>
                    {stage.rounds.map((r, idx) => (
                      <button
                        key={`${r.generation}-${r.attempt}`}
                        type="button"
                        className={idx === roundIndex ? "active" : ""}
                        onClick={() => setRoundIndex(idx)}
                      >
                        {t("patrol.card.roundTag", { generation: r.generation, attempt: r.attempt })}
                      </button>
                    ))}
                  </div>
                )}

                {round ? (
                  <CandidateTable
                    round={round}
                    compareRequest={compareRequest}
                    onInspectSlot={(slot) => setSelectedNodeId(`${selectedPhase}-${slot}`)}
                  />
                ) : (
                  <div className="empty-state">
                    <span>{t("patrol.card.noExecution", { phase: selectedPhase })}</span>
                  </div>
                )}
              </div>
            </section>
          </>
        )}
      </main>
    </>
  );
}
