import type { DailyBar } from "../analytics/daily";
import { useT } from "../i18n";
import { seriesColors } from "./scale";

/**
 * One bar per day, stacked by agent. The empty days are zero and stand as a stub, so the shape of the window is the
 * data: nothing happened on most days, and the chart says so at a glance. No label inside the plot.
 */
export function StackedDays(props: { bars: readonly DailyBar[]; formatY: (value: number) => string }) {
  const { t } = useT();
  const colors = seriesColors(props.bars.flatMap((bar) => bar.segments.map((segment) => segment.id)));
  const peak = Math.max(...props.bars.map((bar) => bar.total), 1);
  const width = 720;
  const height = 180;
  // A wide viewBox: the bars stretch with the panel, and the labels keep their shape.
  const slot = width / Math.max(props.bars.length, 1);
  return (
    <div className="stacked-days">
      <div className="legend">
        {[...new Map(props.bars.flatMap((bar) => bar.segments.map((s) => [s.id, s.label] as const))).entries()].map(
          ([id, label]) => (
            <span className="legend-item" key={id}>
              <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
                <rect width="10" height="10" rx="2" fill={colors.get(id)} />
              </svg>
              <span>{label}</span>
            </span>
          ),
        )}
      </div>
      <svg
        className="stacked-days-svg"
        viewBox={`0 0 ${width} ${height + 18}`}
        role="img"
        aria-label={t("trace.overview.stackLabel", { days: props.bars.length })}
      >
        {props.bars.map((bar, index) => {
          const x = index * slot + slot * 0.2;
          const barWidth = slot * 0.6;
          let y = height;
          return (
            <g key={bar.day}>
              {bar.total === 0 ? (
                // A day with nothing keeps its stub: the gap is part of the answer.
                <rect x={x} y={height - 1} width={barWidth} height="1" fill="var(--rule-strong)">
                  <title>{`${bar.day}: ${props.formatY(0)}`}</title>
                </rect>
              ) : (
                bar.segments
                  .filter((segment) => segment.value > 0)
                  .map((segment) => {
                    const segmentHeight = (segment.value / peak) * height;
                    y -= segmentHeight;
                    return (
                      <rect
                        key={segment.id}
                        x={x}
                        y={y}
                        width={barWidth}
                        height={segmentHeight}
                        fill={colors.get(segment.id)}
                      >
                        <title>{`${bar.day} · ${segment.label}: ${props.formatY(segment.value)}`}</title>
                      </rect>
                    );
                  })
              )}
              <text x={x + barWidth / 2} y={height + 14} textAnchor="middle" fontSize="11" fill="var(--muted)">
                {bar.day.slice(5)}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
