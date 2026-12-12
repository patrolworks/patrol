import { afterEach, describe, expect, test } from "bun:test";
import { fetchArtifact, fetchInputArtifact, openLiveStream, postCard, postCommand, postImprove } from "./api.ts";

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function stubFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>) {
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) =>
    Promise.resolve(handler(String(input), init))) as unknown as typeof fetch;
}

describe("patrol area API client", () => {
  test("fetchArtifact uses apiFetch('/api/patrol/...') without bearer tokens and forwards signal", async () => {
    const controller = new AbortController();
    let seenUrl = "";
    let seenInit: RequestInit | undefined;

    stubFetch((url, init) => {
      seenUrl = url;
      seenInit = init;
      return new Response("diff --git a/x b/x", { status: 200 });
    });

    const body = await fetchArtifact("exec-1", "patch", controller.signal);
    expect(body).toBe("diff --git a/x b/x");
    expect(seenUrl).toBe("/api/patrol/executions/exec-1/artifacts/patch");
    expect(seenInit?.credentials).toBe("same-origin");
    expect(new Headers(seenInit?.headers).get("authorization")).toBeNull();
    expect(seenInit?.signal).toBe(controller.signal);
  });

  test("fetchArtifact and fetchInputArtifact reject with status messages on error", async () => {
    stubFetch(() =>
      Response.json({ error: { code: "module_unavailable", message: "module unavailable" } }, { status: 502 }),
    );
    await expect(fetchArtifact("exec-1", "patch")).rejects.toThrow("Artifact unavailable (502)");

    stubFetch(() => new Response("not found", { status: 404 }));
    await expect(fetchInputArtifact("P-5", "mem-1")).rejects.toThrow("Context unavailable (404)");
  });

  test("postCard, postCommand, and postImprove send X-Patrol-Request through /api/patrol", async () => {
    const calls: { url: string; method?: string; marker: string | null; body?: BodyInit | null }[] = [];
    stubFetch((url, init) => {
      calls.push({
        url,
        ...(init?.method === undefined ? {} : { method: init.method }),
        marker: new Headers(init?.headers).get("x-patrol-request"),
        ...(init?.body === undefined || init.body === null ? {} : { body: init.body }),
      });
      return Response.json({ requestId: 42 }, { status: 202 });
    });

    expect(await postCard("owner/repo", "Title", "Body")).toBe(42);
    expect(await postCommand("P-1", "start", null)).toBe(42);
    await postImprove("owner/repo", "tests");

    expect(calls.map((c) => [c.method, c.url, c.marker])).toEqual([
      ["POST", "/api/patrol/cards", "1"],
      ["POST", "/api/patrol/cards/P-1/commands", "1"],
      ["POST", "/api/patrol/improve", "1"],
    ]);
  });

  test("openLiveStream connects through /api/patrol/live/stream", async () => {
    let seenUrl = "";
    stubFetch((url) => {
      seenUrl = url;
      return new Response("", { status: 200 });
    });
    const response = await openLiveStream();
    expect(response.status).toBe(200);
    expect(seenUrl).toBe("/api/patrol/live/stream");
  });
});
