/** View types returned by the OmniPatrol API. */

export type Phase = "Spec" | "Plan" | "Build";

export type Score = { category: string; score: number; evidence: string };

export type CardSummary = {
  card: string;
  repo: string;
  issue: number | null;
  native?: { url: string | null; sync: "local" | "pending" | "linked" };
  title: string;
  stage: string;
  state: string;
  workflow?: string;
  reason: string;
  updatedAt: number;
};

export type RunInput = { kind: string; id: string; sha256: string };

export type Run = {
  executionId: string;
  harness: string;
  model: string;
  modelEffective?: string | null;
  effort?: string | null;
  profile?: string | null;
  profileHash?: string;
  skillsUsed?: string[];
  configHash?: string;
  inputs?: RunInput[];
  memoryUsed?: boolean;
  contextUsed?: boolean;
  cacheReadTokens?: number;
  cacheWriteTokens?: number;
  reasoningTokens?: number;
  state: string;
  attempt: number;
  infraRetry: number;
  startedAt: number | null;
  seconds: number | null;
  tokens: number;
  costUsd: number | null;
  reason: string;
  artifacts: string[];
};

export type Finding = {
  severity: "blocking" | "major" | "minor";
  category: string;
  summary: string;
  location: string | null;
};

export type Review = Run & { summary: string | null; findings: Finding[]; scores: Score[] };

export type Candidate = {
  slot: string;
  run: Run;
  earlier: Run[];
  review: Review | null;
  earlierReviews: Run[];
  total: number | null;
  eligible: boolean | null;
  ineligibleReason: string;
  winner: boolean;
};

export type Verdict = {
  kind: "highest" | "tiebreak" | "only" | "none" | "pending";
  winner: string | null;
  text: string;
};

export type Round = {
  generation: number;
  attempt: number;
  candidates: Candidate[];
  verdict: Verdict;
  invalidated: string | null;
};

export type StageView = { phase: Phase; rounds: Round[] };

export type PrView = {
  number: number;
  url: string;
  branch?: string;
  checks: string | null;
  status: "open" | "merged" | "cancelled";
};

export type DeployView = {
  status: "none" | "requested" | "ok" | "confirm" | "failed";
  message: string;
  sha: string | null;
  at: number | null;
};

export type CardView = {
  summary: CardSummary;
  workflow?: string;
  stages: StageView[];
  pr: PrView | null;
  deploy: DeployView;
  traceUrl?: string | null;
};

export type WorkflowAgentView = {
  agent: string;
  harness: string;
  model: string;
  effort: string | null;
  contexts: string[];
};

export type WorkflowCandidateView = WorkflowAgentView & {
  slot: string;
};

export type WorkflowStageView = {
  phase: Phase;
  rubric: string;
  candidates: WorkflowCandidateView[];
  reviewer: WorkflowAgentView;
  reviewerFallback: WorkflowAgentView | null;
};

export type WorkflowView = {
  name: string;
  description: string;
  default: boolean;
  handoff: "automatic" | "manual";
  maxReviewAttempts: number;
  enabledThrough: Phase;
  stages: WorkflowStageView[];
};

export type WorkflowsView = {
  default: string;
  workflows: WorkflowView[];
};

export type ProposalDecision = "pending" | "started" | "discarded";
export type ProposalView = {
  card: string;
  repo: string;
  title: string;
  body: string;
  state: string;
  decision: ProposalDecision;
  decidedReason: string | null;
  runId: number | null;
  issueUrl: string | null;
  createdAt: number;
  updatedAt: number;
};
