import type { ParetoPoint } from "../analytics/pareto";
import { useT } from "../i18n";
import { linearScale, numericExtent, seriesColorFor } from "./scale";

export function ParetoScatter(props: {
  title: string;
  points: readonly ParetoPoint[];
  xLabel: string;
  yLabel: string;
  formatX: (value: number) => string;
  formatY: (value: number) => string;
}) {
  const { t } = useT();
  if (props.points.length === 0) {
    return <output className="stat-sub stat-sub-block">{t("trace.pareto.empty")}</output>;
  }

  const width = 560;
  const height = 240;
  const pad = { left: 64, right: 110, top: 18, bottom: 38 };
  const [xMin, xMax] = numericExtent(
    props.points.map((p) => p.x),
    true,
  );
  const [yMin, yMax] = numericExtent(
    props.points.map((p) => p.y),
    true,
  );

  const xOf = linearScale(xMin, xMax, pad.left, width - pad.right);
  const yOf = linearScale(yMin, yMax, height - pad.bottom, pad.top);
  const frontier = props.points.filter((p) => p.onFrontier);
  const frontierPath = frontier
    .map((p, idx) => `${idx === 0 ? "M" : "L"} ${xOf(p.x).toFixed(1)} ${yOf(p.y).toFixed(1)}`)
    .join(" ");

  return (
    <div>
      <svg viewBox={`0 0 ${width} ${height}`} width="100%" role="img" aria-label={props.title}>
        {[yMin, (yMin + yMax) / 2, yMax].map((tick) => (
          <g key={`y-${tick}`}>
            <line
              x1={pad.left}
              x2={width - pad.right}
              y1={yOf(tick)}
              y2={yOf(tick)}
              stroke="var(--rule)"
              strokeDasharray="3 3"
            />
            <text x={pad.left - 8} y={yOf(tick) + 4} textAnchor="end" fontSize="11" fill="var(--muted)" className="num">
              {props.formatY(tick)}
            </text>
          </g>
        ))}

        <text
          x={(pad.left + width - pad.right) / 2}
          y={height - 8}
          textAnchor="middle"
          fontSize="11"
          fill="var(--secondary)"
        >
          {t("trace.pareto.axisLower", {
            label: props.xLabel,
            max: props.formatX(xMax),
          })}
        </text>

        {frontier.length >= 2 && (
          <path d={frontierPath} fill="none" stroke="var(--accent)" strokeWidth="1.5" strokeDasharray="4 3" />
        )}

        {props.points.map((pt) => {
          const cx = xOf(pt.x);
          const cy = yOf(pt.y);
          const color = pt.onFrontier ? "var(--accent)" : seriesColorFor(pt.id);
          return (
            <g key={pt.id}>
              <circle cx={cx} cy={cy} r={pt.onFrontier ? 6 : 4.5} fill={color} stroke="var(--panel)" strokeWidth="1.5">
                <title>
                  {t("trace.pareto.tooltip", {
                    label: pt.label,
                    x: `${props.xLabel}=${props.formatX(pt.x)}`,
                    y: `${props.yLabel}=${props.formatY(pt.y)}`,
                    executions: pt.executions,
                    frontier: pt.onFrontier ? t("trace.pareto.optimal") : "",
                  })}
                </title>
              </circle>
              <text x={cx + 8} y={cy + 3} fontSize="11" fill="var(--ink)" fontWeight={pt.onFrontier ? 600 : 400}>
                {pt.label}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="legend">
        <span className="legend-item">
          <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
            <rect width="10" height="10" rx="2" fill="var(--accent)" />
          </svg>
          <span>{t("trace.pareto.frontier")}</span>
        </span>
      </div>
    </div>
  );
}
