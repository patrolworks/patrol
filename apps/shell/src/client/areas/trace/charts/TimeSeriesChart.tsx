import { formatters } from "../../../../../../../design/i18n.ts";
import { useT } from "../i18n/index";
import { linearScale, numericExtent, seriesColors, splitSegments } from "./scale";

export type TimeChartSeries = {
  id: string;
  label: string;
  points: { time: string; value: number | null }[];
};

export function TimeSeriesChart(props: {
  title: string;
  series: readonly TimeChartSeries[];
  formatY: (value: number) => string;
  floorZero?: boolean;
}) {
  const { t, locale } = useT();
  // One colour per series of this chart: two agents never share one.
  const colors = seriesColors(props.series.map((series) => series.id));
  const allTimes = [...new Set(props.series.flatMap((s) => s.points.map((p) => Date.parse(p.time))))]
    .filter(Number.isFinite)
    .sort((a, b) => a - b);

  if (props.series.length === 0 || allTimes.length === 0) {
    return <output className="stat-sub stat-sub-block">{t("trace.chart.empty", { title: props.title })}</output>;
  }

  const width = 760;
  const height = 220;
  const pad = { left: 68, right: 168, top: 14, bottom: 28 };
  const [yMin, yMax] = numericExtent(
    props.series.flatMap((s) => s.points.map((p) => p.value)),
    props.floorZero ?? true,
  );
  const tMin = allTimes[0] as number;
  const tMax = allTimes.at(-1) as number;

  const xOf = linearScale(tMin, tMax === tMin ? tMin + 1 : tMax, pad.left, width - pad.right);
  const yOf = linearScale(yMin, yMax, height - pad.bottom, pad.top);

  const yTicks = [yMin, (yMin + yMax) / 2, yMax];
  const xLabels = [{ t: tMin, x: xOf(tMin) }, ...(tMax > tMin ? [{ t: tMax, x: xOf(tMax) }] : [])];

  return (
    <div>
      {/* The legend is a caption, not a label inside the plot: small, above the chart. */}
      <div className="legend">
        {props.series.map((s) => (
          <span className="legend-item" key={s.id}>
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
              <rect width="10" height="10" rx="2" fill={colors.get(s.id)} />
            </svg>
            <span>{s.label}</span>
          </span>
        ))}
      </div>
      <svg viewBox={`0 0 ${width} ${height}`} width="100%" role="img" aria-label={props.title}>
        {yTicks.map((tick) => {
          const y = yOf(tick);
          return (
            <g key={`ytick-${tick}`}>
              <line x1={pad.left} x2={width - pad.right} y1={y} y2={y} stroke="var(--rule)" />
              <text x={pad.left - 8} y={y + 4} textAnchor="end" fontSize="11" fill="var(--muted)" className="num">
                {props.formatY(tick)}
              </text>
            </g>
          );
        })}

        {xLabels.map((item, idx) => (
          <text
            key={`xlabel-${item.t}`}
            x={item.x}
            y={height - 6}
            textAnchor={idx === 0 ? "start" : "end"}
            fontSize="11"
            fill="var(--muted)"
            className="num"
          >
            {formatters(locale).dateTime(new Date(item.t))}
          </text>
        ))}

        {props.series.map((s) => {
          const color = colors.get(s.id);
          const segments = splitSegments(s.points.map((p) => ({ x: Date.parse(p.time), y: p.value })));
          const last = [...s.points].reverse().find((p) => p.value !== null);
          const lastX = last ? xOf(Date.parse(last.time)) : 0;
          const lastY = last && last.value !== null ? yOf(last.value) : 0;
          return (
            <g key={s.id}>
              {segments.map((seg) => {
                if (seg.length < 2) {
                  const only = seg[0];
                  if (!only) return null;
                  return (
                    <circle key={`solo-${only.x}`} cx={xOf(only.x)} cy={yOf(only.y)} r="4" fill={color}>
                      <title>{`${s.label}: ${props.formatY(only.y)}`}</title>
                    </circle>
                  );
                }
                const d = seg
                  .map((pt, i) => `${i === 0 ? "M" : "L"} ${xOf(pt.x).toFixed(1)} ${yOf(pt.y).toFixed(1)}`)
                  .join(" ");
                return (
                  <path key={`seg-${seg[0]?.x}`} d={d} fill="none" stroke={color} strokeWidth="2">
                    <title>{`${s.label} (${props.formatY(seg[0]?.y ?? 0)} → ${props.formatY(seg.at(-1)?.y ?? 0)})`}</title>
                  </path>
                );
              })}
              {last && last.value !== null && (
                <circle cx={lastX} cy={lastY} r="4" fill={color}>
                  {/* The last value of the series is in the tooltip of its own point: the legend above says which line
                      is which, and nothing sits on top of the plot. */}
                  <title>{`${s.label}: ${props.formatY(last.value)}`}</title>
                </circle>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}
