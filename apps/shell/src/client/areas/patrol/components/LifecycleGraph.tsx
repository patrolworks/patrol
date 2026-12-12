import { useEffect, useRef, useState } from "react";
import { useLabels, useT } from "../i18n/index.tsx";
import type { CardView, Round } from "../types.ts";
import { GraphCanvas } from "./GraphCanvas.tsx";
import { type GraphDepth, type GraphNode, layout } from "./graph-layout.ts";

export {
  type GraphDepth,
  type GraphEdge,
  type GraphKind,
  type GraphNode,
  type GraphTone,
  layout,
} from "./graph-layout.ts";

const MOTION_STORAGE_KEY = "patrol.motion";

function initialMotion(): boolean {
  if (typeof window === "undefined") return false;
  if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return false;
  try {
    return window.localStorage.getItem(MOTION_STORAGE_KEY) !== "still";
  } catch {
    return true;
  }
}

export function LifecycleGraph({
  view,
  selectedNodeId,
  depth = "compact",
  selectedRound,
  onDepthChange,
  onSelectNode,
  onSelect,
}: {
  view: CardView;
  selectedNodeId?: string | null;
  depth?: GraphDepth;
  selectedRound?: { phase: string; round: Round } | null;
  onDepthChange?(depth: GraphDepth): void;
  onSelectNode?(node: GraphNode): void;
  onSelect(phase: string): void;
}) {
  const { t } = useT();
  const [liveMotion, setLiveMotion] = useState<boolean>(initialMotion);
  const [pageHidden, setPageHidden] = useState(false);
  const [newlyWonIds, setNewlyWonIds] = useState<Set<string>>(() => new Set());
  const seenWinners = useRef<Set<string> | null>(null);

  const { formatDuration, formatTokens, stateLabel } = useLabels();
  const labels = {
    state: stateLabel,
    winner: t("patrol.candidate.winner"),
    eliminated: t("patrol.candidate.eliminated"),
    absent: t("patrol.graph.absent"),
    checks: (value: string) => t("patrol.graph.checks", { value }),
    pending: t("patrol.graph.pending"),
    noDecision: t("patrol.graph.noDecision"),
    memoryOn: t("patrol.graph.memoryOn"),
    memoryOff: t("patrol.graph.memoryOff"),
    contextNone: t("patrol.graph.contextNone"),
    contextTag: t("patrol.graph.contextTag"),
    noInfo: t("patrol.graph.noInfo"),
    decision: (phase: string) => t("patrol.graph.decision", { phase }),
    review: (slot: string) => t("patrol.graph.review", { slot }),
    delivery: t("patrol.graph.delivery"),
    findings: (count: number) => t("patrol.graph.findings", { count }),
    localBranch: t("patrol.graph.localBranch"),
    prLabel: (number: number) => t("patrol.graph.prLabel", { number }),
    deploy: t("patrol.graph.deploy"),
    // The tokens and the time of one node are two figures; the layout draws them apart.
    metrics: (tokens: number, seconds: number | null) =>
      [formatTokens(tokens), formatDuration(seconds)].filter((part) => part !== "").join("\u2003"),
  };
  const { nodes, edges, groups, width, height } = layout(view, depth, selectedRound, labels);

  useEffect(() => {
    const winnersNow = nodes.filter((node) => node.tone === "winner").map((node) => node.id);
    if (seenWinners.current === null) {
      seenWinners.current = new Set(winnersNow);
      return;
    }
    const fresh = winnersNow.filter((id) => !seenWinners.current?.has(id));
    if (fresh.length === 0) return;
    for (const id of fresh) seenWinners.current.add(id);
    setNewlyWonIds(new Set(fresh));
    const timer = window.setTimeout(() => setNewlyWonIds(new Set()), 950);
    return () => window.clearTimeout(timer);
  }, [nodes]);

  useEffect(() => {
    if (typeof document === "undefined") return;
    const onVisibility = () => setPageHidden(document.visibilityState === "hidden");
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, []);

  function toggleMotion() {
    setLiveMotion((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(MOTION_STORAGE_KEY, next ? "live" : "still");
      } catch {}
      return next;
    });
  }

  return (
    <GraphCanvas
      nodes={nodes}
      edges={edges}
      groups={groups}
      width={width}
      height={height}
      svgAriaLabel={t("patrol.graph.issueCycle")}
      viewportAriaLabel={t("patrol.graph.pipeline")}
      selectedNodeId={selectedNodeId ?? null}
      newlyWonIds={newlyWonIds}
      animateFlow={liveMotion && !pageHidden}
      onNodeClick={(node) => {
        if (node.phase) onSelect(node.phase);
        onSelectNode?.(node);
      }}
      legend={
        <>
          <span className="legend-item">
            <span className="legend-swatch winner" aria-hidden="true" />
            <span>{t("patrol.graph.winnerPath")}</span>
          </span>
          <span className="legend-item">
            <span className="legend-swatch active" aria-hidden="true" />
            <span>{t("patrol.graph.running")}</span>
          </span>
          <span className="legend-item">
            <span className="legend-swatch eliminated" aria-hidden="true" />
            <span>{t("patrol.graph.eliminated")}</span>
          </span>
          <span className="legend-item">
            <span className="legend-swatch dimmed" aria-hidden="true" />
            <span>{t("patrol.graph.alternative")}</span>
          </span>
        </>
      }
      toolbarControls={
        <>
          {onDepthChange && (
            <fieldset className="seg" aria-label={t("patrol.graph.nodeDepth")}>
              <button
                type="button"
                className={depth === "compact" ? "active" : ""}
                onClick={() => onDepthChange("compact")}
              >
                {t("patrol.graph.compact")}
              </button>
              <button
                type="button"
                className={depth === "recipe" ? "active" : ""}
                onClick={() => onDepthChange("recipe")}
              >
                {t("patrol.graph.recipe")}
              </button>
            </fieldset>
          )}

          <button
            type="button"
            className={`scope-chip${liveMotion ? " active" : ""}`}
            aria-pressed={liveMotion}
            onClick={toggleMotion}
          >
            {liveMotion ? t("patrol.graph.animated") : t("patrol.graph.static")}
          </button>
        </>
      }
      caption={
        selectedRound && (
          <p className="pipeline-caption">
            {t("patrol.graph.caption", {
              phase: selectedRound.phase,
              generation: selectedRound.round.generation,
              round: selectedRound.round.attempt,
            })}
          </p>
        )
      }
    />
  );
}
