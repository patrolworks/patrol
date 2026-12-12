import { apiFetch } from "../../api.ts";
import type { CardSummary, CardView, ProposalView, WorkflowsView } from "./types.ts";

export type LiveExecution = {
  execution_id: string;
  card_id: string;
  stage: string;
  slot: string;
  harness: string;
  model: string;
  state: string;
  input_tokens: number;
  output_tokens: number;
  started_at: number | null;
  finished_at: number | null;
};

export type ImproveRunView = {
  id: number;
  repo: string;
  state: string;
  source: string;
  requestedBy: string;
  focus: string | null;
  outcome: string | null;
  reason: string | null;
  cardId: string | null;
  createdAt: number;
  updatedAt: number;
};

export type ImproveView = { runs: ImproveRunView[]; repositories: string[]; proposals: ProposalView[] };

export type PullReviewItem = {
  provider: string;
  headSha: string;
  state: "requested" | "done" | "failed";
  requestedAt: number;
  finishedAt: number | null;
  reason: string | null;
  findings: { severity: string; category: string; location: string | null; summary: string }[];
};

export type RequestResult = { handledAt: number | null; outcome: string | null };

async function readErrorMessage(response: Response, fallback: string): Promise<string> {
  const payload = (await response.json().catch(() => null)) as { error?: string | { message?: string } } | null;
  if (typeof payload?.error === "string" && payload.error) return payload.error;
  if (typeof payload?.error === "object" && payload.error !== null && typeof payload.error.message === "string") {
    return payload.error.message;
  }
  return fallback;
}

async function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await apiFetch("patrol", path, signal ? { signal } : {});
  if (!response.ok) throw new Error(await readErrorMessage(response, `Failed to load ${path} (${response.status})`));
  return response.json() as Promise<T>;
}

async function fetchText(path: string, label: string, signal?: AbortSignal): Promise<string> {
  const response = await apiFetch("patrol", path, signal ? { signal } : {});
  if (!response.ok) throw new Error(`${label} (${response.status})`);
  return response.text();
}

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const response = await apiFetch("patrol", path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(await readErrorMessage(response, `Request refused (${response.status})`));
  return response.json() as Promise<T>;
}

export function fetchImprove(signal?: AbortSignal): Promise<ImproveView> {
  return apiGet<ImproveView>("/improve", signal);
}

export async function postImprove(repo: string, focus: string): Promise<void> {
  await postJson<unknown>("/improve", { repo, focus });
}

export async function fetchCards(signal?: AbortSignal): Promise<CardSummary[]> {
  const data = await apiGet<{ cards: CardSummary[] }>("/cards", signal);
  return data.cards;
}

export function fetchCard(cardId: string, signal?: AbortSignal): Promise<CardView> {
  return apiGet<CardView>(`/cards/${encodeURIComponent(cardId)}`, signal);
}

export function fetchArtifact(executionId: string, kind: string, signal?: AbortSignal): Promise<string> {
  return fetchText(
    `/executions/${encodeURIComponent(executionId)}/artifacts/${encodeURIComponent(kind)}`,
    "Artifact unavailable",
    signal,
  );
}

export function fetchInputArtifact(cardId: string, artifactId: string, signal?: AbortSignal): Promise<string> {
  return fetchText(
    `/cards/${encodeURIComponent(cardId)}/inputs/${encodeURIComponent(artifactId)}`,
    "Context unavailable",
    signal,
  );
}

export function fetchPullReviews(cardId: string, signal?: AbortSignal): Promise<PullReviewItem[]> {
  return apiGet<PullReviewItem[]>(`/cards/${encodeURIComponent(cardId)}/pull-reviews`, signal);
}

export async function postCommand(cardId: string, kind: string, arg: string | null): Promise<number> {
  const data = await postJson<{ requestId: number }>(`/cards/${encodeURIComponent(cardId)}/commands`, { kind, arg });
  return data.requestId;
}

export async function postCard(repo: string, title: string, body: string): Promise<number> {
  const data = await postJson<{ requestId: number }>("/cards", { repo, title, body });
  return data.requestId;
}

export function fetchRequest(id: number, signal?: AbortSignal): Promise<RequestResult> {
  return apiGet<RequestResult>(`/requests/${id}`, signal);
}

export function fetchWorkflows(signal?: AbortSignal): Promise<WorkflowsView> {
  return apiGet<WorkflowsView>("/workflows", signal);
}

export function openLiveStream(signal?: AbortSignal): Promise<Response> {
  return apiFetch("patrol", "/live/stream", {
    headers: { Accept: "text/event-stream" },
    ...(signal ? { signal } : {}),
  });
}
