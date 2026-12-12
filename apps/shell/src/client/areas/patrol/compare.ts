import type { CardView, Round, Run } from "./types.ts";

const SCORE_KEYS: Record<string, string> = {
  correctness: "patrol.score.correctness",
  tests: "patrol.score.tests",
  scope: "patrol.score.scope",
  simplicity: "patrol.score.simplicity",
  safety: "patrol.score.safety",
  coverage: "patrol.score.coverage",
  sequencing: "patrol.score.sequencing",
  test_strategy: "patrol.score.testStrategy",
  risk: "patrol.score.risk",
  fit: "patrol.score.fit",
  fidelity: "patrol.score.fidelity",
  completeness: "patrol.score.completeness",
  testability: "patrol.score.testability",
  clarity: "patrol.score.clarity",
};

export const scoreKey = (category: string): string | null => SCORE_KEYS[category] ?? null;

export function scoreRows(round: Round) {
  if (round.verdict.kind === "pending") return [];
  const categories = [
    ...new Set(round.candidates.flatMap((candidate) => candidate.review?.scores.map((score) => score.category) ?? [])),
  ];
  return categories.map((category) => {
    const cells = round.candidates.map(
      (candidate) => candidate.review?.scores.find((score) => score.category === category) ?? null,
    );
    return {
      category,
      cells,
      differs: new Set(cells.filter((cell) => cell !== null).map((cell) => cell.score)).size > 1,
    };
  });
}

export function latestDecided(view: CardView) {
  return (
    [...view.stages].reverse().find((stage) => stage.rounds.some((round) => round.verdict.kind !== "pending"))?.phase ??
    null
  );
}

export function shortProfile(profile: string | null | undefined): string {
  if (!profile) return "";
  return profile.split(/[/:]/).filter(Boolean).at(-1) ?? profile;
}

export function shortHash(hash: string | null | undefined): string {
  if (!hash) return "—";
  return hash.slice(0, 8);
}

export function inputKinds(run: Run): string[] {
  return [...new Set((run.inputs ?? []).map((item) => (item.kind === "context" ? "codebase" : item.kind)))].sort();
}

export type RecipeLabels = {
  memory: string;
  codebase: string;
  repo: string;
  contextOn: string;
  contextOff: string;
  memoryOn: string;
  memoryOff: string;
  defaultEffort: string;
};

const DEFAULT_LABELS: RecipeLabels = {
  memory: "Memory",
  codebase: "codebase",
  repo: "Repository",
  contextOn: "On",
  contextOff: "No context",
  memoryOn: "On",
  memoryOff: "No memory",
  defaultEffort: "default",
};

/** The context types an execution actually received, in a stable order; `null` when it has inputs but none of them. */
export function typedContext(run: Run, labels: RecipeLabels = DEFAULT_LABELS): string | null {
  const kinds = new Set((run.inputs ?? []).map((item) => item.kind));
  const names = ["memory", "context", "codebase", "repo"]
    .map((kind) =>
      kinds.has(kind) ? (kind === "memory" ? labels.memory : kind === "repo" ? labels.repo : labels.codebase) : "",
    )
    .filter(Boolean);
  return names.length > 0 ? [...new Set(names)].join(" + ") : null;
}

export type RecipeEntry = {
  slot: string;
  harness: string;
  model: string;
  effort: string;
  profile: string;
  profileName: string;
  profileHash: string;
  memory: string;
  context: string;
  inputs: string[];
  inputsLabel: string;
};

export type RecipeComparison = {
  entries: RecipeEntry[];
  varies: {
    harness: boolean;
    model: boolean;
    effort: boolean;
    profile: boolean;
    memory: boolean;
    context: boolean;
    inputs: boolean;
  };
  hasDetails: boolean;
};

export function recipeComparison(round: Round, labels: RecipeLabels = DEFAULT_LABELS): RecipeComparison {
  const entries = round.candidates.map((candidate): RecipeEntry => {
    const { run } = candidate;
    const kinds = inputKinds(run);
    const profileName = shortProfile(run.profile);
    const profileHash = shortHash(run.profileHash);
    const model =
      run.modelEffective && run.modelEffective !== run.model ? `${run.model} → ${run.modelEffective}` : run.model;
    return {
      slot: candidate.slot,
      harness: run.harness,
      model,
      effort: run.effort ?? labels.defaultEffort,
      profile: run.profileHash ? `${profileName} (${profileHash})` : profileName,
      profileName,
      profileHash,
      memory: run.memoryUsed === true ? labels.memoryOn : run.memoryUsed === false ? labels.memoryOff : "—",
      context:
        typedContext(run, labels) ??
        (run.contextUsed === true ? labels.contextOn : run.contextUsed === false ? labels.contextOff : "—"),
      inputs: kinds,
      inputsLabel: kinds.length > 0 ? kinds.join(", ") : "—",
    };
  });
  const differs = (pick: (entry: RecipeEntry) => string) => entries.length >= 2 && new Set(entries.map(pick)).size > 1;
  const hasDetails = round.candidates.some(
    (c) =>
      c.run.effort != null ||
      c.run.profile != null ||
      c.run.memoryUsed !== undefined ||
      c.run.contextUsed !== undefined ||
      (c.run.inputs?.length ?? 0) > 0,
  );
  return {
    entries,
    varies: {
      harness: differs((e) => e.harness),
      model: differs((e) => e.model),
      effort: differs((e) => e.effort),
      profile: differs((e) => e.profile),
      memory: differs((e) => e.memory),
      context: differs((e) => e.context),
      inputs: differs((e) => e.inputsLabel),
    },
    hasDetails,
  };
}

export type VerdictSummary = {
  winnerSlot: string | null;
  winnerTotal: number | null;
  runnerUpTotal: number | null;
  margin: number | null;
  decisiveLabels: string[];
  eliminated: { slot: string; reason: string }[];
};

export function verdictSummary(round: Round): VerdictSummary {
  const winnerSlot = round.verdict.winner;
  const winnerTotal = winnerSlot ? (round.candidates.find((c) => c.slot === winnerSlot)?.total ?? null) : null;
  const runnerTotals = round.candidates
    .filter((c) => c.slot !== winnerSlot && c.eligible === true && typeof c.total === "number")
    .map((c) => c.total as number);
  const runnerUpTotal = runnerTotals.length > 0 ? Math.max(...runnerTotals) : null;
  const margin = winnerTotal != null && runnerUpTotal != null ? Number((winnerTotal - runnerUpTotal).toFixed(2)) : null;
  const decisiveLabels = scoreRows(round)
    .filter((row) => row.differs)
    .map((row) => scoreKey(row.category) ?? row.category);
  const eliminated = round.candidates
    .filter((c) => c.eligible === false)
    .map((c) => ({ slot: c.slot, reason: c.ineligibleReason || "eliminated" }));
  return { winnerSlot, winnerTotal, runnerUpTotal, margin, decisiveLabels, eliminated };
}
