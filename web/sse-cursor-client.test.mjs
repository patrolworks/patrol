import test from "node:test";
import assert from "node:assert/strict";
import { SseCursorClient, parseBlindSafeEvent } from "./sse-cursor-client.mjs";

class FakeEventSource {
  constructor(url) {
    this.url = url;
    this.closed = false;
    this.onmessage = null;
    this.onerror = null;
  }
  close() {
    this.closed = true;
  }
  emit(lastEventId, data) {
    this.onmessage?.({ lastEventId, data: JSON.stringify(data) });
  }
  fail() {
    this.onerror?.();
  }
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

function response(status, body) {
  return {
    status,
    ok: status >= 200 && status < 300,
    async json() {
      return body;
    },
  };
}

test("decoder accepts only blind changed:true or public card_id/version", () => {
  assert.deepEqual(parseBlindSafeEvent({ card_id: "c", changed: true }), {
    card_id: "c",
    changed: true,
  });
  assert.deepEqual(parseBlindSafeEvent({ card_id: "c", version: 3 }), {
    card_id: "c",
    version: 3,
  });
  assert.throws(() => parseBlindSafeEvent({ card_id: "c", changed: true, version: 1 }));
  assert.throws(() => parseBlindSafeEvent({ card_id: "c", version: -1 }));
  assert.throws(() => parseBlindSafeEvent({ version: 1 }));
});

test("EventsSource stream, dedup, and processed-cursor-only advance", async () => {
  const sources = [];
  const calls = [];
  const seen = [];
  let failNextReducer = true;
  const client = new SseCursorClient({
    scope: "repo-a",
    fetchImpl: async (url) => {
      calls.push(url);
      return response(200, { requires_resnapshot: false, cursor: "head" });
    },
    eventSourceFactory: (url) => {
      const es = new FakeEventSource(url);
      sources.push(es);
      return es;
    },
    onEvent: async (event) => {
      if (failNextReducer) {
        failNextReducer = false;
        throw new Error("reducer failed");
      }
      seen.push(event);
    },
    onSnapshot: async () => ({ cursor: "snap" }),
  });
  client.start("cursor-0");
  assert.equal(sources.length, 1);
  assert.match(sources[0].url, /^\/api\/events\?repo=repo-a&cursor=cursor-0$/);
  sources[0].emit("c1", { card_id: "card1", version: 1 });
  await tick();
  sources[0].emit("c1", { card_id: "card1", version: 1 });
  await tick();
  sources[0].emit("c2", { card_id: "card1", changed: true });
  await tick();
  assert.equal(seen.length, 0, "reducer failure must not advance processed cursor");
  // Reconnect uses last processed cursor (still cursor-0), not the failed c1.
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(sources.length, 2);
  assert.match(sources[1].url, /cursor=cursor-0/);
  sources[1].emit("c1", { card_id: "card1", version: 1 });
  await tick();
  sources[1].emit("c1", { card_id: "card1", version: 1 });
  await tick();
  sources[1].emit("c2", { card_id: "card1", changed: true });
  await tick();
  assert.equal(seen.length, 2);
  assert.equal(client.lastProcessedCursor, "c2");
  assert.equal(sources[0].closed, true);
  assert.equal(calls.length >= 1, true);
  client.stop();
  assert.equal(client.lastProcessedCursor, null);
});

test("validate/head resnapshot, delayed GET discard, and auth loss clear state", async () => {
  const sources = [];
  const headRequests = [];
  let resolveFirst;
  const firstHead = new Promise((resolve) => {
    resolveFirst = resolve;
  });
  let headCount = 0;
  let authLost = 0;
  let snapshots = 0;
  const client = new SseCursorClient({
    scope: "repo-b",
    fetchImpl: async (url) => {
      headRequests.push(url);
      headCount += 1;
      if (headCount === 1) return firstHead;
      if (headCount === 2) {
        return response(200, { requires_resnapshot: true, cursor: "stale-head" });
      }
      return response(401, {});
    },
    eventSourceFactory: (url) => {
      const es = new FakeEventSource(url);
      sources.push(es);
      return es;
    },
    onEvent: async () => {},
    onSnapshot: async (scope) => {
      snapshots += 1;
      assert.equal(scope, "repo-b");
      return { cursor: "snap-b" };
    },
    onAuthLoss: () => {
      authLost += 1;
    },
  });
  client.start("old-cur");
  sources[0].fail(); // headCount 1 pending
  await tick();
  // A second error/close increments generation; delayed first head response must be discarded.
  client.stop();
  client.start("old-cur");
  sources[1].fail(); // headCount 2 -> requires snapshot
  await tick();
  await tick();
  assert.equal(snapshots, 1);
  assert.equal(sources.length, 3);
  assert.match(sources[2].url, /cursor=snap-b/);
  // Delayed first response resolves after supersession: ignored.
  resolveFirst(response(200, { requires_resnapshot: false, cursor: "head" }));
  await tick();
  assert.equal(sources.length, 3);
  sources[2].fail(); // headCount 3 -> 401
  await tick();
  await tick();
  assert.equal(authLost, 1);
  assert.equal(client.lastProcessedCursor, null);
  assert.equal(client.stopped, true);
  assert.equal(sources[2].closed, true);
  assert.ok(headRequests.every((url) => !url.includes("admin") && !url.includes("token")));
});

test("transient retry is bounded and uses last processed cursor; logout clears", async () => {
  const sources = [];
  let fetches = 0;
  let errors = 0;
  let cleared = 0;
  const scheduled = [];
  const client = new SseCursorClient({
    scope: null,
    maxRetries: 2,
    retryDelaysMs: [1, 2, 3],
    schedule: (fn) => scheduled.push(fn),
    fetchImpl: async () => {
      fetches += 1;
      throw new Error("network down");
    },
    eventSourceFactory: (url) => {
      const es = new FakeEventSource(url);
      sources.push(es);
      return es;
    },
    onEvent: async () => {},
    onSnapshot: async () => ({ cursor: "snap" }),
    onError: (code) => {
      assert.equal(code, "retry_exhausted");
      errors += 1;
    },
    onBlindClear: () => {
      cleared += 1;
    },
  });
  client.start("p1");
  sources[0].fail();
  await tick();
  assert.equal(scheduled.length, 1);
  scheduled.shift()();
  assert.equal(sources.length, 2);
  assert.match(sources[1].url, /^\/api\/events\?cursor=p1$/);
  sources[1].fail();
  await tick();
  assert.equal(scheduled.length, 1);
  scheduled.shift()();
  assert.equal(sources.length, 3);
  sources[2].fail();
  await tick();
  assert.equal(scheduled.length, 0, "third failure exceeds maxRetries=2");
  assert.equal(errors, 1);
  assert.equal(fetches, 3);
  assert.equal(cleared, 3, "each reconnect attempt clears cached blind state");
  assert.equal(client.lastProcessedCursor, "p1");
  client.logout();
  assert.equal(cleared, 4);
  assert.equal(client.lastProcessedCursor, null);
  assert.equal(sources[2].closed, true);
  assert.ok(sources.every((es) => !es.url.includes("patrol_pat") && !es.url.includes("session=")));
});

test("head 410/400 triggers atomic snapshot + new stream; 500 retries bounded with processed cursor", async () => {
  const sources = [];
  const headStatuses = [410, 400, 500, 200];
  let headIndex = 0;
  let snapshots = 0;
  let errors = [];
  const scheduled = [];
  const client = new SseCursorClient({
    scope: "repo-x",
    maxRetries: 0,
    retryDelaysMs: [1],
    schedule: (fn) => scheduled.push(fn),
    fetchImpl: async () => {
      const status = headStatuses[Math.min(headIndex, headStatuses.length - 1)];
      headIndex += 1;
      return response(status, { requires_resnapshot: true, cursor: "head" });
    },
    eventSourceFactory: (url) => {
      const es = new FakeEventSource(url);
      sources.push(es);
      return es;
    },
    onEvent: async () => {},
    onSnapshot: async (scope) => {
      snapshots += 1;
      assert.equal(scope, "repo-x");
      return { cursor: `snap-${snapshots}` };
    },
    onError: (code) => errors.push(code),
  });
  client.start("old");
  sources[0].fail(); // 410 -> snapshot 1
  await tick();
  await tick();
  assert.equal(snapshots, 1);
  assert.match(sources[1].url, /cursor=snap-1/);
  sources[1].fail(); // 400 -> snapshot 2
  await tick();
  await tick();
  assert.equal(snapshots, 2);
  assert.match(sources[2].url, /cursor=snap-2/);
  sources[2].fail(); // 500 -> transient retry bounded (maxRetries 0 => error)
  await tick();
  assert.deepEqual(errors, ["retry_exhausted"]);
  assert.equal(headIndex, 3);
  assert.ok(sources.every((es) => !es.url.includes("token") && !es.url.includes("admin")));
});

test("two web sessions independently dedup same cursor and keep processed cursor per session", async () => {
  const aSources = [];
  const bSources = [];
  const aSeen = [];
  const bSeen = [];
  const factory = (list) => (url) => {
    const es = new FakeEventSource(url);
    list.push(es);
    return es;
  };
  const mk = (sources, seen) =>
    new SseCursorClient({
      scope: "repo-two",
      fetchImpl: async () => response(200, { requires_resnapshot: false, cursor: "head" }),
      eventSourceFactory: factory(sources),
      onEvent: async (event) => {
        seen.push(event.card_id);
      },
      onSnapshot: async () => ({ cursor: "snap" }),
    });
  const a = mk(aSources, aSeen);
  const b = mk(bSources, bSeen);
  a.start("c0");
  b.start("c0");
  aSources[0].emit("c1", { card_id: "card-1", version: 1 });
  bSources[0].emit("c1", { card_id: "card-1", version: 1 });
  await tick();
  aSources[0].emit("c1", { card_id: "card-1", version: 1 });
  bSources[0].emit("c1", { card_id: "card-1", version: 1 });
  aSources[0].emit("c2", { card_id: "card-2", changed: true });
  bSources[0].emit("c2", { card_id: "card-2", changed: true });
  await tick();
  assert.deepEqual(aSeen, ["card-1", "card-2"]);
  assert.deepEqual(bSeen, ["card-1", "card-2"]);
  assert.equal(a.lastProcessedCursor, "c2");
  assert.equal(b.lastProcessedCursor, "c2");
  a.logout();
  assert.equal(a.lastProcessedCursor, null);
  assert.equal(b.lastProcessedCursor, "c2");
  assert.equal(aSources[0].closed, true);
  assert.equal(bSources[0].closed, false);
  b.stop();
});

test("async reducer application is serialized in arrival order without advancing early", async () => {
  const sources = [];
  let releaseFirst;
  const firstGate = new Promise((resolve) => {
    releaseFirst = resolve;
  });
  const seen = [];
  const client = new SseCursorClient({
    scope: "repo-order",
    fetchImpl: async () => response(200, { requires_resnapshot: false, cursor: "head" }),
    eventSourceFactory: (url) => {
      const es = new FakeEventSource(url);
      sources.push(es);
      return es;
    },
    onEvent: async (event) => {
      if (event.card_id === "card-1") {
        await firstGate;
      }
      seen.push(event.card_id);
    },
    onSnapshot: async () => ({ cursor: "snap" }),
  });
  client.start("c0");
  sources[0].emit("c1", { card_id: "card-1", version: 1 });
  sources[0].emit("c2", { card_id: "card-2", version: 2 });
  await tick();
  assert.deepEqual(seen, [], "second event must wait for first reducer in order");
  assert.equal(client.lastProcessedCursor, "c0");
  releaseFirst();
  await tick();
  await tick();
  assert.deepEqual(seen, ["card-1", "card-2"]);
  assert.equal(client.lastProcessedCursor, "c2");
  client.stop();
});
