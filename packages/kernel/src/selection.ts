import { failedGates, type GateResult } from "./gates.ts";
import type { Rubric } from "./rubrics.ts";
import { belowFloor, blockingFindings, majorFindings, type ScoreResult, total } from "./scoring.ts";

export class SelectionError extends Error {
  readonly code = "selection";

  constructor(message: string) {
    super(message);
    this.name = "SelectionError";
  }
}

/**
 * The explicit decision of one round: who wins, who was eligible and why, the totals, the checks each
 * candidate faced, the tie-break that decided it, and the digest that identifies each candidate. It is a value:
 * the same evidence always produces the same decision, and the engine persists it as-is.
 */
export interface CandidateEvidence {
  slot: string;
  digest: string;
  gates: readonly GateResult[];
  score: ScoreResult | null;
  reviewFailed: string | null;
  tokens: number;
  latencySeconds: number;
  size: number;
}

export interface Decision {
  winner: string | null;
  eligible: Record<string, boolean>;
  totals: Record<string, number>;
  checks: Record<string, GateResult[]>;
  reasons: Record<string, string>;
  tiebreak: string | null;
  digests: Record<string, string>;
  feedback: Record<string, string[]>;
}

export const TIEBREAK_ORDER = [
  "fewer major findings",
  "higher score in the heaviest categories",
  "fewer tokens",
  "lower latency",
  "smaller output",
  "earlier slot",
] as const;

function tieKey(rubric: Rubric, evidence: CandidateEvidence): Array<number | string> {
  const score = evidence.score;
  const scored = score !== null && score.status === "scored" ? score : null;
  const majors = scored === null ? 0 : majorFindings(scored).length;
  const heaviest = Math.max(...rubric.categories.map((category) => category.weight));
  const heavyPoints =
    scored === null
      ? 0
      : rubric.categories
          .filter((category) => category.weight === heaviest)
          .reduce((sum, category) => sum + (scored.categories[category.id]?.score ?? 0), 0);
  return [
    majors,
    -heavyPoints,
    evidence.tokens,
    evidence.latencySeconds,
    evidence.size,
    evidence.slot,
  ];
}

function compare(left: readonly (number | string)[], right: readonly (number | string)[]): number {
  const size = Math.max(left.length, right.length);
  for (let index = 0; index < size; index += 1) {
    const a = left[index];
    const b = right[index];
    if (a === undefined || b === undefined || a === b) continue;
    return a < b ? -1 : 1;
  }
  return 0;
}

function reasonOf(rubric: Rubric, evidence: CandidateEvidence): string {
  const failed = failedGates(evidence.gates);
  if (failed.length > 0) {
    return failed
      .map((gate) => `gate ${gate.id} failed${gate.detail ? `: ${gate.detail}` : ""}`)
      .join("; ");
  }
  if (evidence.reviewFailed !== null) return `review failed: ${evidence.reviewFailed}`;
  const score = evidence.score;
  if (score === null) return "not reviewed";
  if (score.status === "blocked") return `review blocked: ${score.prerequisite}`;
  if (blockingFindings(score).length > 0) return "blocking finding";
  const floor = belowFloor(rubric, score);
  if (floor.length > 0) return `below the floor in ${floor.join(", ")}`;
  const points = total(rubric, score);
  if (points < rubric.threshold) return `total below ${rubric.threshold}`;
  return "";
}

function feedbackOf(rubric: Rubric, evidence: CandidateEvidence): string[] {
  const out = failedGates(evidence.gates).map(
    (gate) => `Gate ${gate.id} failed: ${gate.detail || "see the rubric"}`,
  );
  const score = evidence.score;
  if (score !== null) {
    if (score.status === "blocked") {
      out.push(`Review blocked: ${score.prerequisite}`);
      return out;
    }
    for (const finding of score.findings) {
      if (finding.severity === "blocking" || finding.severity === "major") {
        out.push(
          `[${finding.severity}] ${finding.category}: ${finding.summary}${finding.location ? ` (${finding.location})` : ""}`,
        );
      }
    }
    const floor = belowFloor(rubric, score);
    if (floor.length > 0) out.push(`Below the floor in ${floor.join(", ")}`);
    if (total(rubric, score) < rubric.threshold) {
      out.push(`Total ${total(rubric, score)} is below ${rubric.threshold}`);
    }
  }
  return out;
}

/**
 * Choose the winner of one round.
 *
 * A candidate is eligible when every gate passed, the review did not fail, there is no blocking finding, every
 * category is at or above its floor and the total reaches the threshold. Among eligible candidates within the
 * rubric's tie margin of the best total, the order is: fewer major findings, more points in the heaviest
 * categories, fewer tokens, lower latency, smaller output, then the earlier slot name. With no eligible
 * candidate there is no winner and every candidate carries feedback.
 */
export function select(rubric: Rubric, candidates: readonly CandidateEvidence[]): Decision {
  const seen = new Set<string>();
  for (const candidate of candidates) {
    if (seen.has(candidate.slot)) {
      throw new SelectionError(`two candidates share the slot ${candidate.slot}`);
    }
    seen.add(candidate.slot);
    if (candidate.score !== null && candidate.score.candidate !== candidate.slot) {
      throw new SelectionError(
        `the score of slot ${candidate.slot} belongs to ${candidate.score.candidate}`,
      );
    }
  }
  const totals: Record<string, number> = {};
  const checks: Record<string, GateResult[]> = {};
  const digests: Record<string, string> = {};
  for (const candidate of candidates) {
    if (candidate.score !== null && candidate.score.status === "scored") {
      totals[candidate.slot] = total(rubric, candidate.score);
    }
    checks[candidate.slot] = [...candidate.gates];
    digests[candidate.slot] = candidate.digest;
  }
  const reasons: Record<string, string> = {};
  const eligible: Record<string, boolean> = {};
  for (const candidate of candidates) {
    const reason = reasonOf(rubric, candidate);
    reasons[candidate.slot] = reason;
    eligible[candidate.slot] = reason === "";
  }
  const pool = candidates.filter((candidate) => eligible[candidate.slot] === true);
  if (pool.length === 0) {
    return {
      winner: null,
      eligible,
      totals,
      checks,
      reasons,
      tiebreak: null,
      digests,
      feedback: Object.fromEntries(
        candidates.map((candidate) => [candidate.slot, feedbackOf(rubric, candidate)]),
      ),
    };
  }
  const best = Math.max(...pool.map((candidate) => totals[candidate.slot] ?? 0));
  const inMargin = pool
    .filter((candidate) => (totals[candidate.slot] ?? 0) >= best - rubric.tieMargin)
    .sort((left, right) => compare(tieKey(rubric, left), tieKey(rubric, right)));
  const winner = inMargin[0];
  if (winner === undefined) {
    return {
      winner: null,
      eligible,
      totals,
      checks,
      reasons,
      tiebreak: null,
      digests,
      feedback: {},
    };
  }
  let tiebreak: string | null = null;
  const runnerUp = inMargin[1];
  if (runnerUp !== undefined) {
    const left = tieKey(rubric, winner);
    const right = tieKey(rubric, runnerUp);
    const index = left.findIndex((value, position) => value !== right[position]);
    tiebreak = index >= 0 ? (TIEBREAK_ORDER[index] ?? null) : null;
  }
  const feedback: Record<string, string[]> = {};
  for (const candidate of candidates) {
    if (candidate.slot === winner.slot) continue;
    feedback[candidate.slot] = feedbackOf(rubric, candidate);
  }
  return {
    winner: winner.slot,
    eligible,
    totals,
    checks,
    reasons,
    tiebreak,
    digests,
    feedback,
  };
}
