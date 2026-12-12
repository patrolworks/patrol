/**
 * The criteria of the rubrics, as a person reads them. The id stays in the `title` of the cell, so a tooltip still tells
 * exactly which criterion answered.
 */
const CRITERIA: Record<string, string> = {
  correctness: "Correctness",
  eligible: "Eligible for review",
  safety: "Safety",
  scope: "Scope",
  simplicity: "Simplicity",
  tests: "Tests",
  feasibility: "Feasibility",
  completeness: "Completeness",
  risks: "Risks",
  fidelity: "Fidelity",
  clarity: "Clarity",
  testability: "Testability",
  winner: "Winner",
  total: "Total",
};

/** `build.correctness` reads "Correctness (build)"; an id this map does not know is shown as it comes. */
export function rubricName(id: string): string {
  const [phase, ...rest] = id.split(".");
  const criterion = rest.join(".");
  if (phase === undefined || criterion === "" || rest.length !== 1) return id;
  const known = CRITERIA[criterion];
  if (known === undefined) return id;
  return `${known} (${phase})`;
}

/** The scale of every rubric score: a number without it says nothing ("4" of what?). */
export const RUBRIC_MAX = 5;

/** A score with its scale: "4/5", and a dash when there is no score. */
export function rubricScore(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "\u2014";
  return `${value.toFixed(2).replace(/\.?0+$/, "")}/${RUBRIC_MAX}`;
}
