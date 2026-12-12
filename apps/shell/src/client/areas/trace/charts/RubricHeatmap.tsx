import { formatScore, MISSING } from "../analytics/format";
import { comparisonChip } from "../analytics/honesty";
import type { RubricMatrix } from "../analytics/rubric";
import { rubricName } from "../analytics/rubric-names";
import { useT } from "../i18n/index";

export function RubricHeatmap(props: { matrix: RubricMatrix }) {
  const { t } = useT();
  if (props.matrix.rows.length === 0 || props.matrix.columns.length === 0) {
    return <div className="stat-sub">{t("trace.heatmap.empty")}</div>;
  }

  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>{t("trace.heatmap.criterion")}</th>
            <th>{t("trace.heatmap.difference")}</th>
            {/* The same shape as the table: the agent on top, the model under it. */}
            {props.matrix.columns.map((col) => (
              <th key={col.key}>
                {col.label.split(" · ").map((part, index) =>
                  index === 0 ? (
                    <span className="group-main" key={part}>
                      {part}
                    </span>
                  ) : (
                    <span className="group-sub" key={part}>
                      {part}
                    </span>
                  ),
                )}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {props.matrix.rows.map((row) => (
            <tr key={row.criterion}>
              <td>
                <span title={row.criterion}>{rubricName(row.criterion)}</span>
              </td>
              <td>
                {/* One group with a score is not a tie: there is no comparison to make. */}
                {comparisonChip(row.scored ?? 0) === "one-group" ? (
                  <span className="badge">{t("trace.heatmap.oneGroup")}</span>
                ) : row.separates ? (
                  <span className="badge badge-ok">{t("trace.heatmap.separated")}</span>
                ) : (
                  <span className="badge">{t("trace.heatmap.stable")}</span>
                )}
              </td>
              {row.cells.map((cell, idx) => (
                <td key={props.matrix.columns[idx]?.key ?? idx} className="num">
                  {cell.avg === null ? (
                    <span className="stat-sub">{MISSING}</span>
                  ) : (
                    <span>
                      {formatScore(cell.avg)} <span className="stat-sub">({cell.count})</span>
                    </span>
                  )}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
