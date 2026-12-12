import { apiFetch } from "../../api.ts";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export type Repository = {
  repo: string;
  snapshots: number;
  latest: { sha: string; at: string } | null;
};

export type Snapshot = {
  sha: string;
  at: string;
  files: number;
  imports: number;
  cycles: number;
};

export type SnapshotDetail = {
  sha: string;
  at: string;
  summary: {
    files: number;
    imports: number;
    cycles: number;
    signals: string[];
  };
  documents: { path: string; kind: string; bytes: number }[];
};

export type RepositoriesResponse = { repositories: Repository[] };
export type SnapshotsResponse = { snapshots: Snapshot[]; next: string | null };

const PAGE_SIZE = 20;

/** One encoded segment per part, so a repository name never becomes two path segments. */
export function repositoryPath(repo: string): string {
  return repo.split("/").map(encodeURIComponent).join("/");
}

async function readJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  if (!path.startsWith("/repositories")) throw new Error("invalid context path");
  const response = await apiFetch("context", path, signal ? { signal } : {});
  const payload = (await response.json().catch(() => null)) as {
    error?: { code?: string; message?: string };
  } | null;
  if (!response.ok) {
    throw new ApiError(
      response.status,
      payload?.error?.code ?? "http_error",
      payload?.error?.message ?? `HTTP error ${response.status}`,
    );
  }
  return payload as T;
}

export function listRepositories(signal?: AbortSignal) {
  return readJson<RepositoriesResponse>("/repositories", signal);
}

export function listSnapshots(repo: string, cursor: string | null, signal?: AbortSignal) {
  const query = new URLSearchParams({ limit: String(PAGE_SIZE) });
  if (cursor !== null) query.set("cursor", cursor);
  return readJson<SnapshotsResponse>(`/repositories/${repositoryPath(repo)}/snapshots?${query.toString()}`, signal);
}

export function readSnapshot(repo: string, sha: string, signal?: AbortSignal) {
  return readJson<SnapshotDetail>(`/repositories/${repositoryPath(repo)}/snapshots/${encodeURIComponent(sha)}`, signal);
}

export async function readDocument(repo: string, sha: string, path: string, signal?: AbortSignal): Promise<string> {
  const query = new URLSearchParams({ path });
  const response = await apiFetch(
    "context",
    `/repositories/${repositoryPath(repo)}/snapshots/${encodeURIComponent(sha)}/documents?${query.toString()}`,
    signal ? { signal } : {},
  );
  if (!response.ok) {
    const payload = (await response.json().catch(() => null)) as {
      error?: { code?: string; message?: string };
    } | null;
    throw new ApiError(
      response.status,
      payload?.error?.code ?? "http_error",
      payload?.error?.message ?? `HTTP error ${response.status}`,
    );
  }
  return response.text();
}
