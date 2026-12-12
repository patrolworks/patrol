/**
 * Who the installation reads GitHub as. A public installation was given no App: it reads the public repositories
 * anonymously — the clone, the fetch and the read-only API — and needs no secrets file at all. Everything that writes,
 * and every private repository, goes through the installation's App instead. The two are kept apart so that a public
 * read never waits for a credential and no credential is ever sent to a repository that did not ask for one.
 */
import { existsSync } from "node:fs";

/** The three keys of the App, as `setup` asks for them and as `secrets.env` holds them. */
export const APP_KEYS = ["PATROL_APP_ID", "PATROL_APP_KEY_FILE", "PATROL_APP_INSTALLATION"] as const;
export type AppKey = (typeof APP_KEYS)[number];

/**
 * `app`: every key is there and reads are authenticated. `anonymous`: none is there, which is a public installation and
 * not a mistake. `partial`: some are there, which is a configuration that stopped halfway and is never guessed at.
 */
export type Access =
  | { mode: "app"; appId: string; keyFile: string; installationId: string }
  | { mode: "anonymous" }
  | { mode: "partial"; missing: AppKey[] };

export function accessOf(env: Record<string, string | undefined>): Access {
  const given = (key: AppKey) => (env[key] ?? "").trim();
  const missing = APP_KEYS.filter((key) => given(key) === "");
  if (missing.length === APP_KEYS.length) return { mode: "anonymous" };
  if (missing.length > 0) return { mode: "partial", missing };
  return {
    mode: "app",
    appId: given("PATROL_APP_ID"),
    keyFile: given("PATROL_APP_KEY_FILE"),
    installationId: given("PATROL_APP_INSTALLATION"),
  };
}

/** Why this access cannot be used, named one key at a time, or null when it can. */
export function accessProblem(access: Access): string | null {
  if (access.mode === "partial")
    return `the GitHub App is incomplete (missing: ${access.missing.join(", ")}): write all three keys, or none of them for a public installation that reads anonymously`;
  if (access.mode === "app" && !existsSync(access.keyFile))
    return `the private key of the GitHub App is not at ${access.keyFile}`;
  return null;
}

/** The environment git reads with: the App's token when there is one, and never a credential when there is not. */
export function gitEnvOf(access: Access, token: string | null): Record<string, string> {
  const plain = { GIT_TERMINAL_PROMPT: "0" };
  if (access.mode !== "app" || token === null) return plain;
  const basic = Buffer.from(`x-access-token:${token}`).toString("base64");
  return {
    ...plain,
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "http.extraHeader",
    GIT_CONFIG_VALUE_0: `Authorization: Basic ${basic}`,
  };
}

/** The same read of a secrets file, so `setup` and the deploy decide about the App by the same rule. */
export function accessOfFile(read: (key: string) => string | undefined): Access {
  return accessOf(Object.fromEntries(APP_KEYS.map((key) => [key, read(key)])));
}
