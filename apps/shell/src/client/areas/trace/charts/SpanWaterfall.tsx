import { formatDurationMs } from "../analytics/format";
import type { WaterfallNode } from "../analytics/waterfall";
import { useT } from "../i18n/index";

function barColor(node: WaterfallNode, selected: boolean): string {
  if (selected) return "var(--accent)";
  if (node.span.status === "ERROR" || node.span.errorType) {
    return "var(--bad)";
  }
  if (node.span.operation === "invoke_workflow") return "var(--series-4)";
  if (node.span.operation === "execute_tool") return "var(--series-5)";
  return "var(--series-1)";
}

export function SpanWaterfall(props: {
  nodes: readonly WaterfallNode[];
  selectedSpanId: string | null;
  onSelect: (spanId: string) => void;
}) {
  const { t } = useT();
  if (props.nodes.length === 0) {
    return <div className="stat-sub">{t("trace.waterfall.empty")}</div>;
  }

  return (
    <div className="waterfall-wrap">
      {props.nodes.map((node) => {
        const harness = node.span.attributes["patrol.harness"];
        const slot = node.span.attributes["patrol.slot"];
        const selected = props.selectedSpanId === node.span.spanId;
        const label = [node.span.name, harness ? `(${[harness, slot].filter(Boolean).join(", ")})` : null]
          .filter(Boolean)
          .join(" ");
        const indent = "\u00A0\u00A0".repeat(Math.min(node.depth, 8));

        return (
          <button
            type="button"
            key={`${node.span.traceId}:${node.span.spanId}`}
            className={`waterfall-row${selected ? " selected" : ""}`}
            onClick={() => props.onSelect(node.span.spanId)}
          >
            <div className="waterfall-label" title={label}>
              <span className="mono">
                {indent}
                {label}
              </span>
              {node.selections.map((sel) => (
                <span key={`${sel.attempt}:${sel.winnerSlot}`} className="badge badge-ok ml-sm">
                  vencedor {sel.winnerSlot}
                </span>
              ))}
              {node.evaluations.length > 0 && <span className="badge ml-sm">{node.evaluations.length} nota(s)</span>}
            </div>

            <svg className="waterfall-svg" viewBox="0 0 100 12" preserveAspectRatio="none" aria-hidden="true">
              <rect width="100" height="12" rx="3" fill="var(--sunk)" />
              <rect
                x={node.leftPct}
                y="2"
                width={Math.max(1.5, node.widthPct)}
                height="8"
                rx="2"
                fill={barColor(node, selected)}
              />
            </svg>

            <div className="num stat-sub waterfall-dur">{formatDurationMs(node.durationMs)}</div>
          </button>
        );
      })}
      <div className="legend">
        <span className="legend-item">
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <rect width="10" height="10" rx="2" fill="var(--series-4)" />
          </svg>
          workflow
        </span>
        <span className="legend-item">
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <rect width="10" height="10" rx="2" fill="var(--series-5)" />
          </svg>
          {t("trace.waterfall.tool")}
        </span>
        <span className="legend-item">
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <rect width="10" height="10" rx="2" fill="var(--series-1)" />
          </svg>
          {t("trace.waterfall.stage")}
        </span>
        <span className="legend-item">
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <rect width="10" height="10" rx="2" fill="var(--bad)" />
          </svg>
          {t("trace.waterfall.error")}
        </span>
        <span className="legend-item">
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <rect width="10" height="10" rx="2" fill="var(--accent)" />
          </svg>
          {t("trace.waterfall.selected")}
        </span>
      </div>
    </div>
  );
}
