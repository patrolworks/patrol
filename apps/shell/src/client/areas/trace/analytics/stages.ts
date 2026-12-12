/**
 * The stages of a run in the order they happen. The summary answers them alphabetically, and a flow read out of
 * alphabetical order is a flow nobody can follow: spec, then plan, then build, each with its review after it.
 */
const FLOW = ["spec", "plan", "build"] as const;
const REVIEW = "-review";

/** The known stages in workflow order, and anything else after them, keeping the order the server sent. */
export function orderedStages(stages: readonly string[]): string[] {
  const rank = (stage: string): number => {
    const base = stage.endsWith(REVIEW) ? stage.slice(0, -REVIEW.length) : stage;
    const at = FLOW.indexOf(base as (typeof FLOW)[number]);
    if (at === -1) return FLOW.length * 2;
    return at * 2 + (stage.endsWith(REVIEW) ? 1 : 0);
  };
  return [...stages].sort((a, b) => rank(a) - rank(b));
}
