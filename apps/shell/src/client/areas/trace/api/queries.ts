import { apiRequest } from "./client";
import type {
  CompareResponse,
  FacetsResponse,
  ListMemoriesResponse,
  MetricSeriesResponse,
  RecallMemoriesResponse,
  ScopeInfo,
  SearchSessionsResponse,
  SessionDetailResponse,
  ToolsResponse,
  TrendsResponse,
} from "./types";

export const fetchScopes = (signal?: AbortSignal) =>
  apiRequest<{ scopes: ScopeInfo[] }>("/v1/scopes", signal ? { signal } : {});

export const fetchFacets = (input: { scopes: string[]; since: string; until: string }, signal?: AbortSignal) =>
  apiRequest<FacetsResponse>("/v1/facets", { body: input, ...(signal ? { signal } : {}) });

export const fetchCompare = (
  input: {
    scopes: string[];
    since: string;
    until: string;
    groupBy: string[];
    filters: Record<string, string>;
  },
  signal?: AbortSignal,
) => apiRequest<CompareResponse>("/v1/compare", { body: input, ...(signal ? { signal } : {}) });

export const fetchTrends = (
  input: {
    scopes: string[];
    since: string;
    until: string;
    interval: number;
    groupBy: string[];
    filters: Record<string, string>;
    scoreName?: string;
  },
  signal?: AbortSignal,
) => apiRequest<TrendsResponse>("/v1/trends", { body: input, ...(signal ? { signal } : {}) });

export const fetchTools = (
  input: {
    scopes: string[];
    since: string;
    until: string;
    groupBy: string[];
    filters: Record<string, string>;
  },
  signal?: AbortSignal,
) => apiRequest<ToolsResponse>("/v1/tools", { body: input, ...(signal ? { signal } : {}) });

export const searchSessions = (
  input: {
    scopes: string[];
    since?: string;
    until?: string;
    filters?: Record<string, string>;
    hasError?: boolean;
    query?: string;
    limit?: number;
    cursor?: string;
  },
  signal?: AbortSignal,
) =>
  apiRequest<SearchSessionsResponse>("/v1/sessions/search", {
    body: input,
    ...(signal ? { signal } : {}),
  });

export const fetchSessionDetail = (
  input: {
    scope: string;
    sessionId: string;
    traceId?: string;
    limit?: number;
    cursor?: string;
  },
  signal?: AbortSignal,
) => {
  const params = new URLSearchParams();
  if (input.traceId) params.set("traceId", input.traceId);
  if (input.limit) params.set("limit", String(input.limit));
  if (input.cursor) params.set("cursor", input.cursor);
  const qs = params.toString();
  return apiRequest<SessionDetailResponse>(
    `/v1/scopes/${encodeURIComponent(input.scope)}/sessions/${encodeURIComponent(input.sessionId)}${qs ? `?${qs}` : ""}`,
    signal ? { signal } : {},
  );
};

export const fetchMetric = (
  input: {
    scope: string;
    name: string;
    stat: "sum" | "count" | "avg" | "max" | "p50" | "p95" | "p99";
    since: string;
    until?: string;
    groupBy?: string[];
    interval?: number;
  },
  signal?: AbortSignal,
) => {
  const params = new URLSearchParams({
    name: input.name,
    stat: input.stat,
    since: input.since,
  });
  if (input.until) params.set("until", input.until);
  if (input.groupBy?.length) params.set("groupBy", input.groupBy.join(","));
  if (input.interval) params.set("interval", String(input.interval));
  return apiRequest<MetricSeriesResponse>(
    `/v1/scopes/${encodeURIComponent(input.scope)}/metrics?${params.toString()}`,
    signal ? { signal } : {},
  );
};

export const listMemories = (
  input: {
    scope: string;
    tags?: string[];
    sessionId?: string;
    limit?: number;
    cursor?: string;
  },
  signal?: AbortSignal,
) =>
  apiRequest<ListMemoriesResponse>("/v1/memories/list", {
    body: input,
    ...(signal ? { signal } : {}),
  });

export const recallMemories = (
  input: {
    scope: string;
    query: string;
    tags: string[];
    maxTokens?: number;
  },
  signal?: AbortSignal,
) =>
  apiRequest<RecallMemoriesResponse>("/v1/memories/recall", {
    body: input,
    ...(signal ? { signal } : {}),
  });
