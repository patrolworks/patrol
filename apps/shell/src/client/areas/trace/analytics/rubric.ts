import type { CompareGroup } from "../api/types";
import { groupLabel } from "./format";

export type RubricCell = {
  avg: number | null;
  count: number;
};

export type RubricRow = {
  criterion: string;
  /** How many groups answered this criterion: one group is not a comparison. */
  scored: number;
  separates: boolean;
  spread: number;
  cells: RubricCell[];
};

export type RubricMatrix = {
  columns: { key: string; label: string }[];
  rows: RubricRow[];
};

/**
 * Builds a criterion x group matrix highlighting criteria that most separate candidates.
 */
export function buildRubricMatrix(groups: readonly CompareGroup[]): RubricMatrix {
  const columns = groups.map((g) => ({
    key: JSON.stringify(g.key),
    label: groupLabel(g.key),
  }));
  const criteriaSet = new Set<string>();
  for (const g of groups) {
    for (const s of g.scores) criteriaSet.add(s.name);
  }

  const rows: RubricRow[] = [...criteriaSet].map((criterion) => {
    const cells = groups.map((g) => {
      const match = g.scores.find((s) => s.name === criterion);
      return { avg: match?.avg ?? null, count: match?.count ?? 0 };
    });
    const values = cells.map((c) => c.avg).filter((v): v is number => v !== null && Number.isFinite(v));
    const spread = values.length >= 2 ? Math.max(...values) - Math.min(...values) : 0;
    return {
      criterion,
      scored: values.length,
      separates: spread > 0.05,
      spread,
      cells,
    };
  });

  rows.sort((a, b) => (b.spread !== a.spread ? b.spread - a.spread : a.criterion.localeCompare(b.criterion)));
  return { columns, rows };
}
