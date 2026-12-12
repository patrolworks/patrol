/**
 * Who the installation reads GitHub as: the App it was given, or nobody when it is public. The difference is one of
 * credentials, and it has to be impossible for a public read to wait for one, and for a private read to go without.
 */
import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { accessOf, accessOfFile, accessProblem, gitEnvOf } from "./github-access.ts";

const APP = { PATROL_APP_ID: "1111", PATROL_APP_KEY_FILE: "/keys/app.pem", PATROL_APP_INSTALLATION: "2222" };

test("no key at all is a public installation, and not a configuration that stopped halfway", () => {
  expect(accessOf({})).toEqual({ mode: "anonymous" });
  expect(accessOf({ PATROL_APP_ID: "", PATROL_APP_KEY_FILE: "  " })).toEqual({ mode: "anonymous" });
  // Another secret in the file says nothing about the App.
  expect(accessOf({ PATROL_OCR_LLM_TOKEN: "t" })).toEqual({ mode: "anonymous" });
  // A public installation is missing nothing, and nothing is written on a clone.
  expect(accessProblem({ mode: "anonymous" })).toBeNull();
  expect(gitEnvOf({ mode: "anonymous" }, null)).toEqual({ GIT_TERMINAL_PROMPT: "0" });
});

test("the App is the three keys together, and its token is the only credential git gets", () => {
  const access = accessOf(APP);
  expect(access).toEqual({
    mode: "app",
    appId: "1111",
    keyFile: "/keys/app.pem",
    installationId: "2222",
  });
  const env = gitEnvOf(access, "t-1");
  expect(env.GIT_TERMINAL_PROMPT).toBe("0");
  expect(env.GIT_CONFIG_COUNT).toBe("1");
  // The header is the one git sends, and the token in it is the App's: nothing else goes into a public clone.
  const basic = (env.GIT_CONFIG_VALUE_0 ?? "").replace("Authorization: Basic ", "");
  expect(Buffer.from(basic, "base64").toString()).toBe("x-access-token:t-1");
});

test("half an App is named key by key, and never guessed at", () => {
  const partial = accessOf({ PATROL_APP_ID: "1111", PATROL_APP_KEY_FILE: "/keys/app.pem" });
  expect(partial).toEqual({ mode: "partial", missing: ["PATROL_APP_INSTALLATION"] });
  expect(accessProblem(partial)).toContain("missing: PATROL_APP_INSTALLATION");
  expect(accessProblem(partial)).toContain("or none of them");
});

test("an App whose private key is not there says which file, not that git failed", () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-access-"));
  try {
    const key = join(dir, "app.pem");
    const missing = accessOf({ ...APP, PATROL_APP_KEY_FILE: key });
    expect(accessProblem(missing)).toBe(`the private key of the GitHub App is not at ${key}`);
    writeFileSync(key, "key\n");
    expect(accessProblem(accessOf({ ...APP, PATROL_APP_KEY_FILE: key }))).toBeNull();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a secrets file is read by the same rule as the environment", () => {
  const file = new Map([
    ["PATROL_APP_ID", "1"],
    ["PATROL_APP_INSTALLATION", "2"],
  ]);
  expect(accessOfFile((key) => file.get(key))).toEqual({ mode: "partial", missing: ["PATROL_APP_KEY_FILE"] });
  expect(accessOfFile(() => undefined)).toEqual({ mode: "anonymous" });
});
