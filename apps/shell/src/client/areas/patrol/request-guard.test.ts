import { describe, expect, test } from "bun:test";
import { createRequestGuard } from "./request-guard.ts";

describe("createRequestGuard", () => {
  test("aborts superseded requests and ignores out-of-order responses", async () => {
    const guard = createRequestGuard();
    const committed: string[] = [];

    let resolveFirst!: (value: string) => void;
    let resolveSecond!: (value: string) => void;
    const firstPromise = new Promise<string>((resolve) => {
      resolveFirst = resolve;
    });
    const secondPromise = new Promise<string>((resolve) => {
      resolveSecond = resolve;
    });

    const req1 = guard.begin();
    const firstTask = firstPromise.then((value) => {
      if (req1.isCurrent()) committed.push(value);
    });

    const req2 = guard.begin();
    const secondTask = secondPromise.then((value) => {
      if (req2.isCurrent()) committed.push(value);
    });

    expect(req1.signal.aborted).toBe(true);
    expect(req1.isCurrent()).toBe(false);
    expect(req2.signal.aborted).toBe(false);
    expect(req2.isCurrent()).toBe(true);

    resolveSecond("Contexto spec");
    resolveFirst("Contexto memory");
    await Promise.all([firstTask, secondTask]);

    expect(committed).toEqual(["Contexto spec"]);
  });

  test("cancel aborts active request and discards late completions or errors", async () => {
    const guard = createRequestGuard();
    const events: string[] = [];

    let rejectPending!: (reason?: unknown) => void;
    const pending = new Promise<string>((_, reject) => {
      rejectPending = reject;
    });

    const req = guard.begin();
    const task = pending
      .then((value) => {
        if (req.isCurrent()) events.push(`ok:${value}`);
      })
      .catch(() => {
        if (req.isCurrent()) events.push("error");
      });

    guard.cancel();
    expect(req.signal.aborted).toBe(true);
    expect(req.isCurrent()).toBe(false);

    rejectPending(new Error("aborted"));
    await task;
    expect(events).toEqual([]);
  });

  test("allows new sequential requests after cancel", () => {
    const guard = createRequestGuard();
    const first = guard.begin();
    guard.cancel();
    expect(first.isCurrent()).toBe(false);

    const next = guard.begin();
    expect(next.signal.aborted).toBe(false);
    expect(next.isCurrent()).toBe(true);
  });
});
