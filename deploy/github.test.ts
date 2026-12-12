import { expect, test } from "bun:test";
import { generateKeyPairSync, verify } from "node:crypto";
import { appClient, publicClient } from "./github.ts";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const pem = privateKey.export({ type: "pkcs1", format: "pem" }).toString();

function server() {
  const seen: { url: string; auth: string; method: string }[] = [];
  const fetchImpl = async (url: string, init: RequestInit) => {
    const auth = (init.headers as Record<string, string>).authorization ?? "";
    seen.push({ url, auth, method: init.method ?? "GET" });
    if (url.endsWith("/access_tokens"))
      return Response.json({ token: "t-1", expires_at: "2999-01-01T00:00:00Z" }, { status: 201 });
    return url.endsWith("/bad") ? new Response("no", { status: 404 }) : Response.json({ ok: 1 });
  };
  return { seen, client: appClient({ appId: "7", pem, installationId: "9", fetchImpl }) };
}

test("signs as the App, asks one installation token and keeps it", async () => {
  const s = server();
  expect(await s.client.get("/repos/o/r")).toEqual({ ok: 1 });
  await s.client.get("/repos/o/r");
  expect(await s.client.token()).toBe("t-1");
  expect(s.seen.map((call) => [call.method, call.url])).toEqual([
    ["POST", "https://api.github.com/app/installations/9/access_tokens"],
    ["GET", "https://api.github.com/repos/o/r"],
    ["GET", "https://api.github.com/repos/o/r"],
  ]);
  expect(s.seen[1]?.auth).toBe("Bearer t-1");
  const [head, body, signature] = (s.seen[0]?.auth.slice(7) ?? "").split(".");
  const signed = Buffer.from(`${head}.${body}`);
  expect(verify("RSA-SHA256", signed, publicKey, Buffer.from(signature ?? "", "base64url"))).toBe(true);
  expect(JSON.parse(Buffer.from(body ?? "", "base64url").toString()).iss).toBe("7");
});

test("a refusal says the status and the path, never the body", async () => {
  const s = server();
  await expect(s.client.get("/bad")).rejects.toThrow("GET /bad: HTTP 404");
});

test("a public installation reads with no credential at all, and never asks for a token", async () => {
  const seen: { url: string; headers: Record<string, string>; method: string }[] = [];
  const client = publicClient({
    fetchImpl: async (url, init) => {
      seen.push({ url, headers: init.headers as Record<string, string>, method: init.method ?? "GET" });
      return Response.json([{ number: 1 }]);
    },
  });
  expect(await client.get("/repos/o/r/commits/abc/pulls")).toEqual([{ number: 1 }]);
  expect(seen.map((call) => [call.method, call.url])).toEqual([
    ["GET", "https://api.github.com/repos/o/r/commits/abc/pulls"],
  ]);
  expect(seen[0]?.headers.authorization).toBeUndefined();
  expect(seen.some((call) => call.url.endsWith("/access_tokens"))).toBe(false);
});
