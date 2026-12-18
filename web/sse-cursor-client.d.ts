// Public types for the R2.2.1 web SSE cursor client (EventSource + validate/head).
// Mirrors the Rust decoder shapes: blind events are exactly `{card_id, changed:true}` and
// public events are exactly `{card_id, version}`; no auth material is ever stored or put in URLs.

export type BlindSafeEvent =
  | { card_id: string; changed: true }
  | { card_id: string; version: number };

export interface ValidateHeadResponse {
  requires_resnapshot: boolean;
  cursor: string;
}

export interface SnapshotResult {
  cursor: string;
}

export interface SseCursorClientOptions {
  fetchImpl: typeof fetch;
  eventSourceFactory: (url: string) => EventSource;
  scope?: string | null;
  onEvent: (event: BlindSafeEvent) => void | Promise<void>;
  onSnapshot: (scope: string | null) => Promise<SnapshotResult>;
  onAuthLoss?: () => void;
  onBlindClear?: () => void;
  onError?: (code: string) => void;
  schedule?: (fn: () => void, delayMs: number) => void;
  maxRetries?: number;
  retryDelaysMs?: number[];
}

export class SseCursorClient {
  constructor(options: SseCursorClientOptions);
  readonly lastProcessedCursor: string | null;
  readonly stopped: boolean;
  start(initialCursor?: string | null): void;
  stop(): void;
  logout(): void;
}

export function parseBlindSafeEvent(value: unknown): BlindSafeEvent;
