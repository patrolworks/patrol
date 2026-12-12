/**
 * The deploy's one door to GitHub. A public installation was given no App: its reads — the clone, the fetch, the gate —
 * go anonymously, and it needs no credential to work. A private one reads and writes as its App. Building both from one
 * place is what keeps a public read from ever waiting for a token, and a private read from going without one.
 */
import { readFileSync } from "node:fs";
import { type AppClient, appClient, type FetchLike, publicClient, type Reader } from "./github.ts";
import { type Access, accessOf, accessProblem, gitEnvOf } from "./github-access.ts";

export type GithubSource = {
  /** Who this run is: the App, or nobody. Throws when half an App was configured. */
  access(): Access;
  /** The reads: through the App when there is one, and anonymously when the installation was given none. */
  reader(): Reader;
  /** The App itself: only what writes to GitHub, or reaches a private repository, asks for it. */
  app(): AppClient;
  /** What git reads with: the App's token when there is one, and never a credential when there is not. */
  gitEnv(): Promise<Record<string, string>>;
};

/** `env` is read on every use, so a setup that writes a key mid-run is seen by the install that follows it. */
export function githubSource(
  env: Record<string, string | undefined>,
  options: { fetchImpl?: FetchLike } = {},
): GithubSource {
  let client: AppClient | null = null;
  let anonymous: Reader | null = null;

  function access(): Access {
    const found = accessOf(env);
    const problem = accessProblem(found);
    if (problem) throw new Error(problem);
    return found;
  }

  function app(): AppClient {
    const found = access();
    if (found.mode !== "app") throw new Error("the GitHub App is not configured: this command needs it");
    client ??= appClient({
      appId: found.appId,
      pem: readFileSync(found.keyFile, "utf8"),
      installationId: found.installationId,
      ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
    });
    return client;
  }

  function reader(): Reader {
    const found = access();
    if (found.mode === "app") return app();
    anonymous ??= publicClient(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {});
    return anonymous;
  }

  return {
    access,
    reader,
    app,
    async gitEnv() {
      const found = access();
      return gitEnvOf(found, found.mode === "app" ? await app().token() : null);
    },
  };
}
