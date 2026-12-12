/** Strict client-side types mirroring apps/query/src/outputs.ts. */

export type IntegerValue = number | string | null;

export type ScopeInfo = {
  slug: string;
  name: string;
};

export type ScoreSummary = {
  name: string;
  avg: number | null;
  count: number;
};

export type CompareGroup = {
  key: Record<string, string | null>;
  executions: number;
  failures: number;
  inputTokens: IntegerValue;
  outputTokens: IntegerValue;
  cacheReadTokens: IntegerValue;
  cacheWriteTokens: IntegerValue;
  cacheWrite1hTokens: IntegerValue;
  reasoningTokens: IntegerValue;
  costUsd: number | null;
  avgCostUsd: number | null;
  reportedCostUsd: number | null;
  unpriced: number;
  avgDurationMs: number | null;
  p50DurationMs: number | null;
  p95DurationMs: number | null;
  avgQueueMs: number | null;
  toolCalls: number;
  scores: ScoreSummary[];
};

export type CompareResponse = {
  groups: CompareGroup[];
  truncated: boolean;
};

export type TrendPoint = {
  time: string;
  executions: number;
  failures: number;
  inputTokens: IntegerValue;
  outputTokens: IntegerValue;
  cacheReadTokens: IntegerValue;
  cacheWriteTokens: IntegerValue;
  reasoningTokens: IntegerValue;
  costUsd: number | null;
  unpriced: number;
  avgDurationMs: number | null;
  p95DurationMs: number | null;
  avgScore: number | null;
  scoreCount: number;
};

export type TrendSeries = {
  key: Record<string, string | null>;
  points: TrendPoint[];
};

export type TrendsResponse = {
  interval: number;
  truncated: boolean;
  series: TrendSeries[];
};

export type ToolGroup = {
  key: Record<string, string | null>;
  calls: number;
  errors: number;
  executions: number;
  avgDurationMs: number | null;
  p50DurationMs: number | null;
  p95DurationMs: number | null;
  totalDurationMs: number;
};

export type ToolsResponse = {
  truncated: boolean;
  groups: ToolGroup[];
};

export type FacetsResponse = {
  harnesses: string[];
  providers: string[];
  models: string[];
  stages: string[];
  agents: string[];
  efforts: string[];
  memoryStates: string[];
  ciStates: string[];
  configHashes: string[];
  profileHashes: string[];
  errorTypes: string[];
  evaluationNames: string[];
  toolNames: string[];
  metricNames: string[];
  services: string[];
};

export type CrossSessionSummary = {
  scope: string;
  sessionId: string;
  issue: string | null;
  startedAt: string;
  endedAt: string;
  services: string[];
  harnesses: string[];
  models: string[];
  stages: string[];
  spans: number;
  executions: number;
  errors: number;
  inputTokens: IntegerValue;
  outputTokens: IntegerValue;
  cacheReadTokens: IntegerValue;
  costUsd: number | null;
  unpriced: number;
  scores: ScoreSummary[];
};

export type SearchSessionsResponse = {
  sessions: CrossSessionSummary[];
  nextCursor: string | null;
};

export type SessionSpan = {
  traceId: string;
  spanId: string;
  parentSpanId: string | null;
  name: string;
  kind: string;
  operation: string | null;
  agentName: string | null;
  providerName: string | null;
  requestModel: string | null;
  responseModel: string | null;
  finishReasons: string[];
  serviceName: string;
  environment: string | null;
  startedAt: string;
  endedAt: string;
  status: string;
  statusMessage: string | null;
  errorType: string | null;
  usage: {
    input: IntegerValue;
    output: IntegerValue;
    cacheRead: IntegerValue;
    cacheWrite: IntegerValue;
    cacheWrite1h: IntegerValue;
    reasoning: IntegerValue;
  };
  costUsd: number | null;
  pricingVersion: string | null;
  reportedCostUsd: number | null;
  attributes: Record<string, string>;
  resourceAttributes: Record<string, string>;
  events: { name: string; time: string; attributes: Record<string, unknown> }[];
};

export type SessionLog = {
  id: string;
  time: string;
  eventName: string | null;
  severityNumber: number;
  severityText: string | null;
  body: unknown;
  traceId: string | null;
  spanId: string | null;
  attributes: Record<string, string>;
};

export type SessionEvaluation = {
  name: string;
  score: number | null;
  label: string | null;
  explanation: string | null;
  time: string;
  traceId: string | null;
  spanId: string | null;
  responseId: string | null;
};

export type SessionDetailResponse = {
  sessionId: string;
  spans: SessionSpan[];
  logs: SessionLog[];
  evaluations: SessionEvaluation[];
  nextCursor: string | null;
};

export type MetricSeriesResponse = {
  name: string;
  unit: string | null;
  type: string | null;
  stat: string;
  series: {
    attributes: Record<string, string | null>;
    points: { time: string; value: IntegerValue }[];
  }[];
};

export type ListedMemory = {
  documentId: string;
  content: string;
  context: string;
  tags: string[];
  occurredAt: string;
  sessionId: string | null;
  revision: number;
};

export type ListMemoriesResponse = {
  memories: ListedMemory[];
  nextCursor: string | null;
};

export type RecallMemoriesResponse = {
  memories: {
    text: string;
    kind: string | null;
    occurredAt: string;
    score: number;
    proofCount: number;
    documentId: string;
    tags: string[];
    sessionId: string | null;
  }[];
};

export type HealthResponse = {
  status: "ok" | "degraded";
  postgres?: { status: string };
  telemetry?: { status: string };
};
