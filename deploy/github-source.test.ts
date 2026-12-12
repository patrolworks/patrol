/**
 * The one door to GitHub. A public installation reads anonymously and writes nothing; a private one reads and writes as
 * its App; half an App is refused by name. What is asserted here is only ever that a credential is, or is not, sent.
 */
import { expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { githubSource } from "./github-source.ts";

const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const pem = privateKey.export({ type: "pkcs1", format: "pem" }).toString();

/** A GitHub that answers every read, and hands out a token when it is asked for one. */
function server() {
  const seen: { url: string; auth: string | undefined }[] = [];
  const fetchImpl = async (url: string, init: RequestInit) => {
    seen.push({ url, auth: (init.headers as Record<string, string>).authorization });
    if (url.endsWith("/access_tokens")) return Response.json({ token: "t-1", expires_at: "2999-01-01T00:00:00Z" });
    return Response.json([]);
  };
  return { seen, fetchImpl };
}

test("a public installation reads with no credential and has no App to write with", async () => {
  const s = server();
  const github = githubSource({ PATROL_SECRETS: "/home/x/.config/patrol/secrets.env" }, { fetchImpl: s.fetchImpl });

  expect(github.access()).toEqual({ mode: "anonymous" });
  await github.reader().get("/repos/o/r/commits/abc/pulls");
  expect(s.seen).toEqual([{ url: "https://api.github.com/repos/o/r/commits/abc/pulls", auth: undefined }]);
  // Nothing is minted: a public installation never asks GitHub for a token.
  expect(s.seen.some((call) => call.url.endsWith("/access_tokens"))).toBe(false);
  // And the clone is told not to ask for anything either.
  expect(await github.gitEnv()).toEqual({ GIT_TERMINAL_PROMPT: "0" });
  expect(() => github.app()).toThrow("the GitHub App is not configured");
});

test("a private installation reads and clones as its App, and mints one token for both", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-source-"));
  const keyFile = join(dir, "app.pem");
  writeFileSync(keyFile, pem);
  try {
    const s = server();
    const github = githubSource(
      { PATROL_APP_ID: "7", PATROL_APP_KEY_FILE: keyFile, PATROL_APP_INSTALLATION: "9" },
      { fetchImpl: s.fetchImpl },
    );

    expect(github.access().mode).toBe("app");
    await github.reader().get("/repos/o/r/commits/abc/pulls");
    // The gate is one of the reads that goes through the App.
    expect(s.seen.map((call) => call.auth?.startsWith("Bearer "))).toEqual([true, true]);
    const env = await github.gitEnv();
    expect(env.GIT_CONFIG_KEY_0).toBe("http.extraHeader");
    const token = Buffer.from((env.GIT_CONFIG_VALUE_0 ?? "").replace("Authorization: Basic ", ""), "base64").toString();
    expect(token).toBe("x-access-token:t-1");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("half an App stops the read that would have hidden it", () => {
  const github = githubSource({ PATROL_APP_ID: "7" });
  expect(() => github.access()).toThrow(
    "the GitHub App is incomplete (missing: PATROL_APP_KEY_FILE, PATROL_APP_INSTALLATION)",
  );
  expect(() => github.reader()).toThrow("or none of them");
});
