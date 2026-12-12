import { type ReactNode, useMemo, useState } from "react";
import { MISSING } from "../analytics/format";
import { useT } from "../i18n";

export type Column<T> = {
  id: string;
  label: string;
  sortValue?: (row: T) => number | string | null;
  render: (row: T) => ReactNode;
  numeric?: boolean;
};

export function DataTable<T>(props: {
  rows: readonly T[];
  columns: readonly Column<T>[];
  rowKey: (row: T) => string;
  initialSort?: { id: string; dir: "asc" | "desc" };
  onRowClick?: (row: T) => void;
  emptyText?: string;
}) {
  const [sort, setSort] = useState(props.initialSort ?? null);

  const sorted = useMemo(() => {
    if (!sort) return [...props.rows];
    const col = props.columns.find((c) => c.id === sort.id);
    if (!col?.sortValue) return [...props.rows];
    const factor = sort.dir === "asc" ? 1 : -1;
    return [...props.rows].sort((a, b) => {
      const av = col.sortValue?.(a) ?? null;
      const bv = col.sortValue?.(b) ?? null;
      if (av === null && bv === null) return 0;
      if (av === null) return 1;
      if (bv === null) return -1;
      if (typeof av === "number" && typeof bv === "number") {
        return (av - bv) * factor;
      }
      return String(av).localeCompare(String(bv)) * factor;
    });
  }, [props.rows, props.columns, sort]);

  const { t } = useT();
  if (props.rows.length === 0) {
    return <div className="stat-sub">{props.emptyText ?? t("trace.common.empty")}</div>;
  }

  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            {props.columns.map((col) => {
              const active = sort?.id === col.id;
              return (
                <th key={col.id}>
                  {col.sortValue ? (
                    <button
                      type="button"
                      className="sort-btn"
                      onClick={() =>
                        setSort({
                          id: col.id,
                          dir: active && sort?.dir === "desc" ? "asc" : "desc",
                        })
                      }
                    >
                      <span>{col.label}</span>
                      <span aria-hidden="true">{active ? (sort.dir === "desc" ? "↓" : "↑") : ""}</span>
                    </button>
                  ) : (
                    col.label
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.map((row) => (
            <tr
              key={props.rowKey(row)}
              tabIndex={props.onRowClick ? 0 : undefined}
              onClick={props.onRowClick ? () => props.onRowClick?.(row) : undefined}
              onKeyDown={
                props.onRowClick
                  ? (e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        props.onRowClick?.(row);
                      }
                    }
                  : undefined
              }
              style={props.onRowClick ? { cursor: "pointer" } : undefined}
            >
              {props.columns.map((col) => {
                const cell = col.render(row);
                // A value that is not there is one dash, and the reason is in its tooltip.
                const missing = cell === MISSING || (typeof cell === "string" && cell === MISSING);
                return (
                  <td
                    key={col.id}
                    className={[col.numeric ? "num" : "", missing ? "na" : ""].join(" ").trim() || undefined}
                  >
                    {missing ? (
                      <abbr title={t("trace.common.missingWhy")} aria-label={t("trace.common.missingWhy")}>
                        {MISSING}
                      </abbr>
                    ) : (
                      cell
                    )}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
