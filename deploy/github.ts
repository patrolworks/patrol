/**
 * The little of the GitHub API a deploy reads: as the Patrol's App when the installation has one, and as anybody at all
 * when the repositories are public. The reads and the writes are the same calls; only the credential in them differs.
 */
import { createSign } from "node:crypto";

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

/** The reads: what a gate needs of a repository, and nothing that writes to it. */
export type Reader = { get(path: string): Promise<unknown> };

export type AppClient = Reader & {
  /** An installation token, renewed before it ends. */
  token(): Promise<string>;
};

const API = "https://api.github.com";
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");

async function call(send: FetchLike, method: string, path: string, bearer: string | null): Promise<unknown> {
  const response = await send(`${API}${path}`, {
    method,
    headers: {
      ...(bearer === null ? {} : { authorization: `Bearer ${bearer}` }),
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      "user-agent": "patrol-deploy",
    },
    signal: AbortSignal.timeout(30_000),
  });
  // The body may repeat what was sent: only the status and the path are said.
  if (!response.ok) throw new Error(`${method} ${path}: HTTP ${response.status}`);
  return response.json();
}

/**
 * The read-only API with no credential: what a public installation uses for the gate. Its rate limit is the anonymous
 * one, which is why every call here is a read that a deploy cannot avoid making.
 */
export function publicClient(options: { fetchImpl?: FetchLike } = {}): Reader {
  const send = options.fetchImpl ?? fetch;
  return { get: async (path) => call(send, "GET", path, null) };
}

export function appClient(app: {
  appId: string;
  pem: string;
  installationId: string;
  fetchImpl?: FetchLike;
}): AppClient {
  const send = app.fetchImpl ?? fetch;
  let kept = { token: "", expires: 0 };
  const call_ = (method: string, path: string, bearer: string) => call(send, method, path, bearer);

  function assertion(): string {
    const now = Math.floor(Date.now() / 1000);
    const head = `${encode({ alg: "RS256", typ: "JWT" })}.${encode({ iat: now - 60, exp: now + 540, iss: app.appId })}`;
    return `${head}.${createSign("RSA-SHA256").update(head).sign(app.pem).toString("base64url")}`;
  }

  async function token(): Promise<string> {
    if (kept.expires - Date.now() < 300_000) {
      const made = (await call_("POST", `/app/installations/${app.installationId}/access_tokens`, assertion())) as {
        token: string;
        expires_at: string;
      };
      kept = { token: made.token, expires: Date.parse(made.expires_at) };
    }
    return kept.token;
  }

  return { token, get: async (path) => call_("GET", path, await token()) };
}
