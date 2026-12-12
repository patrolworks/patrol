import { expect, test } from "bun:test";
import { apiFetch, onSessionExpired } from "./api.ts";

test("apiFetch sends cookies and marks only writes", async () => {
  const original = globalThis.fetch;
  const seen: RequestInit[] = [];
  Object.defineProperty(globalThis, "fetch", {
    configurable: true,
    writable: true,
    value: async (_url: string, init: RequestInit) => {
      seen.push(init);
      return new Response();
    },
  });
  try {
    await apiFetch("sample", "/cards");
    await apiFetch("sample", "/cards", { method: "POST" });
    expect(seen.map((item) => item.credentials)).toEqual(["same-origin", "same-origin"]);
    expect(new Headers(seen[0]?.headers).get("x-patrol-request")).toBeNull();
    expect(new Headers(seen[1]?.headers).get("x-patrol-request")).toBe("1");
  } finally {
    globalThis.fetch = original;
  }
});

test("only a shell 401 signals session expiry, not a module credential error", async () => {
  const original = globalThis.fetch;
  let status = 502;
  let count = 0;
  const stop = onSessionExpired(() => {
    count++;
  });
  Object.defineProperty(globalThis, "fetch", {
    configurable: true,
    writable: true,
    value: async () => new Response(null, { status }),
  });
  try {
    await apiFetch("sample", "/cards");
    expect(count).toBe(0);
    status = 401;
    await apiFetch("sample", "/cards");
    expect(count).toBe(1);
  } finally {
    stop();
    globalThis.fetch = original;
  }
});
