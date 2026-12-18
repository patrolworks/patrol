// Durable cursor SSE client (EventSource + JSON validate/head). No dependencies, no auth in
// storage or URLs: the browser sends the HttpOnly session cookie automatically to same-origin
// endpoints; cursors are opaque non-credential tokens.

export const DEFAULT_MAX_RETRIES = 5;
export const DEFAULT_RETRY_DELAYS_MS = [100, 200, 400, 800, 1500];

export class SseCursorClient {
  constructor(options) {
    if (!options || typeof options.fetchImpl !== "function") {
      throw new TypeError("fetchImpl is required");
    }
    if (typeof options.eventSourceFactory !== "function") {
      throw new TypeError("eventSourceFactory is required");
    }
    if (typeof options.onEvent !== "function") {
      throw new TypeError("onEvent reducer is required");
    }
    if (typeof options.onSnapshot !== "function") {
      throw new TypeError("onSnapshot callback is required");
    }
    this.fetchImpl = options.fetchImpl;
    this.eventSourceFactory = options.eventSourceFactory;
    this.onEvent = options.onEvent;
    this.onSnapshot = options.onSnapshot;
    this.onAuthLoss = options.onAuthLoss || (() => {});
    this.onBlindClear = options.onBlindClear || (() => {});
    this.onError = options.onError || (() => {});
    this.schedule = options.schedule || ((fn, delay) => setTimeout(fn, delay));
    this.scope = options.scope || null; // null = global, string repo = explicit repo scope
    this.maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    this.retryDelays = options.retryDelaysMs || DEFAULT_RETRY_DELAYS_MS;
    this.generation = 0;
    this.source = null;
    this.lastProcessedCursor = null;
    this.processed = new Set();
    this.processedOrder = [];
    this.stopped = true;
    this.transientFailures = 0;
    this.messageChain = Promise.resolve();
  }

  _scopeQuery(extra) {
    const params = new URLSearchParams();
    if (this.scope !== null && this.scope !== undefined) {
      params.set("repo", this.scope);
    }
    for (const [key, value] of Object.entries(extra || {})) {
      if (value !== null && value !== undefined && value !== "") {
        params.set(key, value);
      }
    }
    const query = params.toString();
    return query ? `?${query}` : "";
  }

  _streamUrl(cursor) {
    return `/api/events${this._scopeQuery(cursor ? { cursor } : {})}`;
  }

  _headUrl(cursor) {
    return `/api/events/head${this._scopeQuery(cursor ? { cursor } : {})}`;
  }

  _closeSource() {
    if (this.source) {
      try {
        this.source.close();
      } catch {
        // ignore close errors from fake/real EventSource
      }
      this.source = null;
    }
  }

  _notifyBlindClear() {
    if (typeof this.onBlindClear === "function") {
      this.onBlindClear();
    }
  }

  _resetProcessed() {
    this.lastProcessedCursor = null;
    this.processed.clear();
    this.processedOrder = [];
  }

  _clearState() {
    this._resetProcessed();
    this._notifyBlindClear();
  }

  _rememberProcessed(cursor) {
    if (!cursor) return;
    this.lastProcessedCursor = cursor;
    this.processed.add(cursor);
    this.processedOrder.push(cursor);
    while (this.processedOrder.length > 1024) {
      const old = this.processedOrder.shift();
      this.processed.delete(old);
    }
  }

  _openStream(cursor, generation) {
    if (this.stopped || generation !== this.generation) return;
    this._closeSource();
    const source = this.eventSourceFactory(this._streamUrl(cursor));
    this.source = source;
    source.onmessage = (message) => {
      // Serialize reducer application in arrival order: async reducers must never apply a
      // later cursor before an earlier one or advance the processed cursor out of order.
      this.messageChain = this.messageChain
        .then(() => this._handleMessage(message, generation))
        .catch(() => {});
    };
    source.onerror = () => {
      void this._handleSourceError(generation);
    };
  }

  async _handleMessage(message, generation) {
    if (this.stopped || generation !== this.generation) return;
    const cursor = message && message.lastEventId ? message.lastEventId : "";
    if (!cursor || this.processed.has(cursor)) {
      return; // duplicate/ack replay or missing opaque id: never advance
    }
    let payload;
    try {
      payload = typeof message.data === "string" ? JSON.parse(message.data) : message.data;
    } catch {
      this._scheduleReconnect(generation);
      return;
    }
    if (!payload || typeof payload.card_id !== "string") {
      this._scheduleReconnect(generation);
      return;
    }
    try {
      // Advance the processed cursor ONLY after the reducer/refetch applied the event.
      await this.onEvent(payload);
    } catch {
      // Reducer failed: do not advance; reconnect from the last processed cursor.
      if (!this.stopped && generation === this.generation) {
        this._scheduleReconnect(generation);
      }
      return;
    }
    if (this.stopped || generation !== this.generation) return;
    this._rememberProcessed(cursor);
  }

  async _handleSourceError(generation) {
    if (this.stopped || generation !== this.generation) return;
    this._closeSource();
    // Reconnect may cross a reveal/revocation: discard cached blind UI state immediately while
    // keeping the last processed cursor for replay/head validation.
    this._notifyBlindClear();
    const probeGeneration = ++this.generation;
    const cursor = this.lastProcessedCursor;
    let response;
    try {
      response = await this.fetchImpl(this._headUrl(cursor), {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "application/json" },
      });
    } catch {
      if (this.stopped || probeGeneration !== this.generation) return;
      this._retryTransient(probeGeneration);
      return;
    }
    // Discard any response from a superseded validation (delayed GET).
    if (this.stopped || probeGeneration !== this.generation) return;
    if (response.status === 401 || response.status === 403) {
      this._resetProcessed();
      this.stopped = true;
      this.onAuthLoss();
      return;
    }
    if (response.status === 400 || response.status === 410) {
      this._resetProcessed();
      await this._resnapshot(probeGeneration);
      return;
    }
    if (!response.ok) {
      this._retryTransient(probeGeneration);
      return;
    }
    let head;
    try {
      head = await response.json();
    } catch {
      if (probeGeneration === this.generation) this._retryTransient(probeGeneration);
      return;
    }
    if (this.stopped || probeGeneration !== this.generation) return;
    if (head && head.requires_resnapshot === true) {
      this._resetProcessed();
      await this._resnapshot(probeGeneration);
      return;
    }
    this.transientFailures = 0;
    this._openStream(this.lastProcessedCursor, probeGeneration);
  }

  _retryTransient(generation) {
    if (this.stopped || generation !== this.generation) return;
    if (this.transientFailures >= this.maxRetries) {
      this.onError("retry_exhausted");
      return;
    }
    const delay =
      this.retryDelays[Math.min(this.transientFailures, this.retryDelays.length - 1)];
    this.transientFailures += 1;
    this.schedule(() => {
      if (this.stopped || generation !== this.generation) return;
      this._openStream(this.lastProcessedCursor, generation);
    }, delay);
  }

  _scheduleReconnect(generation) {
    if (this.stopped || generation !== this.generation) return;
    this._closeSource();
    const nextGeneration = ++this.generation;
    this.schedule(() => {
      if (this.stopped || nextGeneration !== this.generation) return;
      void this._handleSourceError(nextGeneration);
    }, 0);
  }

  async _resnapshot(generation) {
    if (this.stopped || generation !== this.generation) return;
    let snapshot;
    try {
      snapshot = await this.onSnapshot(this.scope);
    } catch {
      if (!this.stopped && generation === this.generation) {
        this._retryTransient(generation);
      }
      return;
    }
    if (this.stopped || generation !== this.generation) return;
    if (!snapshot || typeof snapshot.cursor !== "string" || snapshot.cursor.length === 0) {
      this._retryTransient(generation);
      return;
    }
    this.transientFailures = 0;
    this._rememberProcessed(snapshot.cursor);
    this._openStream(snapshot.cursor, generation);
  }

  start(initialCursor = null) {
    if (this.source) throw new Error("client already started");
    this.stopped = false;
    this.transientFailures = 0;
    this.generation += 1;
    const generation = this.generation;
    if (initialCursor) {
      this._rememberProcessed(initialCursor);
    }
    this._openStream(initialCursor, generation);
  }

  stop() {
    this.stopped = true;
    this.generation += 1;
    this._closeSource();
    this._clearState();
  }

  logout() {
    this.stop();
  }
}

export function parseBlindSafeEvent(value) {
  if (!value || typeof value !== "object" || typeof value.card_id !== "string") {
    throw new TypeError("invalid event payload");
  }
  if (Object.prototype.hasOwnProperty.call(value, "changed")) {
    if (value.changed !== true || "version" in value || "seq" in value) {
      throw new TypeError("invalid blind event payload");
    }
    return { card_id: value.card_id, changed: true };
  }
  if (typeof value.version !== "number" || !Number.isInteger(value.version) || value.version < 0) {
    throw new TypeError("invalid public event payload");
  }
  return { card_id: value.card_id, version: value.version };
}
