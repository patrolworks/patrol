import { type ReactNode, useEffect, useRef, useState } from "react";
import { useT } from "../i18n/index.tsx";
import { type GraphEdge, type GraphGroup, type GraphNode, truncateLabel } from "./graph-layout.ts";

/** Shared SVG pipeline canvas with pan, zoom, groups, edges, and nodes. */
export function GraphCanvas({
  nodes,
  edges,
  groups,
  width,
  height,
  svgAriaLabel,
  viewportAriaLabel,
  legend,
  toolbarControls,
  caption,
  selectedNodeId,
  newlyWonIds,
  animateFlow = false,
  onNodeClick,
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  groups: GraphGroup[];
  width: number;
  height: number;
  svgAriaLabel: string;
  viewportAriaLabel: string;
  legend: ReactNode;
  toolbarControls?: ReactNode;
  caption?: ReactNode;
  selectedNodeId?: string | null;
  newlyWonIds?: Set<string>;
  animateFlow?: boolean;
  onNodeClick?(node: GraphNode): void;
}) {
  const { t } = useT();
  const [zoom, setZoom] = useState(1);
  const viewport = useRef<HTMLDivElement>(null);
  const dragStart = useRef<{ x: number; scrollLeft: number } | null>(null);

  useEffect(() => {
    const container = viewport.current;
    if (!selectedNodeId || !container) return;
    const node = nodes.find((item) => item.id === selectedNodeId);
    if (!container || !node) return;
    const left = (node.x + 8) * zoom;
    const right = left + node.width * zoom;
    if (left < container.scrollLeft || right > container.scrollLeft + container.clientWidth) {
      container.scrollTo({ left: Math.max(0, left - (container.clientWidth - node.width * zoom) / 2) });
    }
  }, [selectedNodeId, zoom, nodes]);

  function resetViewport() {
    setZoom(1);
    viewport.current?.scrollTo({ left: 0, behavior: "smooth" });
  }

  return (
    <div className="pipeline-shell">
      <div className="pipeline-toolbar">
        <div className="pipeline-legend">{legend}</div>

        <div className="pipeline-controls">
          {toolbarControls}

          <fieldset className="seg" aria-label={t("patrol.graph.viewControls")}>
            <button
              type="button"
              aria-label={t("patrol.graph.zoomOut")}
              onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.15).toFixed(2))))}
            >
              {"−"}
            </button>
            <button type="button" aria-label={t("patrol.graph.reset")} onClick={resetViewport}>
              {Math.round(zoom * 100)}%
            </button>
            <button
              type="button"
              aria-label={t("patrol.graph.zoomIn")}
              onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
            >
              {"+"}
            </button>
          </fieldset>
        </div>
      </div>

      {caption}

      <section
        className="table-scroll pipeline-viewport"
        ref={viewport}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a scroll viewport must take focus so the arrow keys pan the graph
        tabIndex={0}
        aria-label={viewportAriaLabel}
        onPointerDown={(event) => {
          if (event.pointerType !== "mouse" || (event.target as Element).closest("a")) return;
          dragStart.current = { x: event.clientX, scrollLeft: event.currentTarget.scrollLeft };
          event.currentTarget.setPointerCapture(event.pointerId);
        }}
        onPointerMove={(event) => {
          const start = dragStart.current;
          if (!start) return;
          event.currentTarget.scrollLeft = start.scrollLeft - (event.clientX - start.x);
        }}
        onPointerUp={() => {
          dragStart.current = null;
        }}
        onPointerCancel={() => {
          dragStart.current = null;
        }}
      >
        <svg
          className="graph-svg"
          role="img"
          aria-label={svgAriaLabel}
          viewBox={`-8 0 ${width + 16} ${height}`}
          // Fitted to the width it is given: the graph opens showing the whole pipeline, not cut on the right.
          style={{ width: `min(${(width + 16) * zoom}px, 100%)` }}
        >
          <g>
            <g className="graph-groups">
              {groups.map((group) => (
                <g key={group.phase}>
                  <rect x={group.x} y="8" width={group.width} height={height - 16} rx="12" />
                  <text className="graph-group-title" x={group.x + 14} y="31">
                    {group.phase}
                  </text>
                  <text className="graph-group-round" x={group.x + group.width - 14} y="31" textAnchor="end">
                    {group.round}
                  </text>
                  <line x1={group.x + 14} x2={group.x + group.width - 14} y1="43" y2="43" />
                </g>
              ))}
            </g>

            {edges.map((edge) => {
              const toneClass = edge.winner
                ? "winner"
                : edge.active
                  ? "active"
                  : edge.eliminated
                    ? "eliminated"
                    : edge.dashed
                      ? "dashed"
                      : edge.solid
                        ? "solid"
                        : "";
              const cls = toneClass ? `graph-edge ${toneClass}` : "graph-edge";
              return <path key={edge.id} className={cls} d={edge.d} fill="none" />;
            })}

            {animateFlow && (
              <g className="flow-overlay">
                {edges
                  .filter((edge) => edge.winner || edge.active)
                  .map((edge) => (
                    <path
                      key={`flow-${edge.id}`}
                      className={`graph-flow-pulse ${edge.winner ? "winner" : "active"} flow-step-${Math.min(11, edge.stepOrder)}`}
                      d={edge.d}
                      fill="none"
                      pathLength={100}
                    />
                  ))}
              </g>
            )}

            {nodes.map((node) => {
              const selected = selectedNodeId === node.id;
              const justWon = newlyWonIds?.has(node.id) ?? false;
              const classes = [
                "graph-node",
                onNodeClick ? "interactive" : "",
                node.tone,
                selected ? "selected" : "",
                justWon ? "just-won" : "",
              ]
                .filter(Boolean)
                .join(" ");

              const inner = (
                <>
                  <title>
                    {node.description
                      ? `${node.title} | ${node.detail} | ${node.description}`
                      : `${node.title} | ${node.detail}`}
                  </title>
                  <rect width={node.width} height={node.height} rx="8" />
                  {justWon && (
                    <rect className="graph-ripple" width={node.width} height={node.height} rx="8" fill="none" />
                  )}
                  <text className="graph-node-title" x="10" y="21">
                    {truncateLabel(node.title, 20)}
                  </text>
                  {node.scoreBadge && (
                    <text className="graph-node-score" x={node.width - 10} y="21" textAnchor="end">
                      {node.scoreBadge}
                    </text>
                  )}
                  <text className="graph-node-detail" x="10" y="42">
                    {truncateLabel(node.detail, 22)}
                  </text>
                  {node.contextLine && (
                    <text className="graph-node-meta" x="10" y="59">
                      {node.contextLine}
                    </text>
                  )}
                  {node.meta && (
                    <text className="graph-node-meta" x="10" y="60">
                      {node.meta}
                    </text>
                  )}
                  {node.recipeLine && (
                    <text className="graph-node-meta" x="10" y="74">
                      {node.recipeLine}
                    </text>
                  )}
                  {node.metrics && (
                    <text className="graph-node-meta" x="10" y="90">
                      {node.metrics}
                    </text>
                  )}
                </>
              );

              return (
                <g key={node.id} transform={`translate(${node.x} ${node.y})`}>
                  {onNodeClick ? (
                    <a
                      href={`#${node.id}`}
                      className={classes}
                      aria-label={`${node.title}: ${node.detail}`}
                      aria-current={selected ? "step" : undefined}
                      onClick={(event) => {
                        event.preventDefault();
                        onNodeClick(node);
                      }}
                    >
                      {inner}
                    </a>
                  ) : (
                    <g className={classes} aria-label={`${node.title}: ${node.detail}`}>
                      {inner}
                    </g>
                  )}
                </g>
              );
            })}
          </g>
        </svg>
      </section>
    </div>
  );
}
