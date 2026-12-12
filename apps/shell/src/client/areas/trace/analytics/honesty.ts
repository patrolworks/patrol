/**
 * The three rules that keep the numbers honest: a small base never shows a percentage, an error is always named by
 * what it counts, and a comparison of one group is not a tie.
 */

/** Below this, a rate is shown as "1 of 2": a percentage over four executions shouts what it does not know. */
export const SMALL_BASE = 5;

export type Share = { kind: "rate"; rate: number } | { kind: "count"; part: number; whole: number } | { kind: "empty" };

/** A part of a whole, as a rate when the base is big enough and as a count when it is not. */
export function share(part: number, whole: number): Share {
  if (whole <= 0) return { kind: "empty" };
  if (whole < SMALL_BASE) return { kind: "count", part, whole };
  return { kind: "rate", rate: part / whole };
}

/** What a reader sees for that share: "14.3%" or "1 of 2", and the same dash for nothing at all. */
export function shareText(value: Share, formatPercent: (rate: number) => string): string {
  if (value.kind === "empty") return "\u2014";
  if (value.kind === "count") return `${value.part} of ${value.whole}`;
  return formatPercent(value.rate);
}

/** A share is quiet when its base is small: the caller draws it in grey, without emphasis. */
export const isSmallBase = (value: Share): boolean => value.kind === "count";

/** How many groups of a comparison carry a score: one group is not a tie, it is a comparison nobody can make. */
export function comparisonChip(groupsWithScore: number): "one-group" | "tie" | "separated" | "none" {
  if (groupsWithScore <= 1) return groupsWithScore === 1 ? "one-group" : "none";
  return "tie" as const;
}

export type ExecutionTotals = {
  runs: number;
  executions: number;
  agents: number;
  failedExecutions: number;
  toolErrors: number;
  unpricedExecutions: number;
};

type ExecutionRow = {
  run: string;
  agent: string;
  failed: boolean;
  toolErrors: number;
  priced: boolean;
};

/**
 * The totals of one window, computed in one place: every screen that shows "failed" or "errors" reads these, so the
 * same number never appears twice with two meanings.
 */
export function totalsOf(rows: readonly ExecutionRow[]): ExecutionTotals {
  return {
    runs: new Set(rows.map((row) => row.run)).size,
    executions: rows.length,
    agents: new Set(rows.map((row) => row.agent)).size,
    failedExecutions: rows.filter((row) => row.failed).length,
    toolErrors: rows.reduce((sum, row) => sum + row.toolErrors, 0),
    unpricedExecutions: rows.filter((row) => !row.priced).length,
  };
}
