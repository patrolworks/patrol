import { z } from "zod";

export type AlertEvent = {
  repository: string;
  workflow: string;
  conclusion: string;
  sha: string;
  url: string;
  date: string;
};

type Issue = { number: number; title: string; pull_request?: unknown };

/** A workflow name identifies one issue; a serialized workflow prevents duplicate creations. */
export async function mainAlert(event: AlertEvent, token: string, fetchImpl: typeof fetch = fetch): Promise<void> {
  if (event.conclusion !== "failure" && event.conclusion !== "success") return;
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(event.repository)) throw new Error("Invalid repository");
  const root = `https://api.github.com/repos/${event.repository}`;
  const title = `CI red on main: ${event.workflow}`;
  const request = async (path: string, method = "GET", body?: unknown): Promise<Response> => {
    const response = await fetchImpl(`${root}${path}`, {
      method,
      headers: {
        accept: "application/vnd.github+json",
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "x-github-api-version": "2022-11-28",
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!response.ok && !(method === "GET" && path === "/labels/ci-red" && response.status === 404)) {
      throw new Error(`GitHub request failed (${method}, HTTP ${response.status})`);
    }
    return response;
  };
  let issue: Issue | undefined;
  for (let page = 1; ; page++) {
    const response = await request(`/issues?state=open&labels=ci-red&per_page=100&page=${page}`);
    const issues: Issue[] = z
      .array(z.object({ number: z.number().int().positive(), title: z.string(), pull_request: z.unknown().optional() }))
      .parse(await response.json());
    issue = issues.find((entry) => entry.title === title && entry.pull_request === undefined);
    if (issue || issues.length < 100) break;
  }
  if (event.conclusion === "success") {
    if (!issue) return;
    await request(`/issues/${issue.number}/comments`, "POST", { body: `green again at ${event.sha}` });
    await request(`/issues/${issue.number}`, "PATCH", { state: "closed" });
    return;
  }
  const body = `CI failed at ${event.date}\n\nCommit: ${event.sha}\nRun: ${event.url}`;
  if (issue) {
    await request(`/issues/${issue.number}/comments`, "POST", { body });
  } else {
    const label = await request("/labels/ci-red");
    if (label.status === 404) await request("/labels", "POST", { name: "ci-red", color: "b60205" });
    await request("/issues", "POST", { title, body, labels: ["ci-red"] });
  }
}

if (import.meta.main) {
  const payload = z
    .object({
      repository: z.object({ full_name: z.string() }),
      workflow_run: z.object({
        name: z.enum(["ci", "install-e2e"]),
        head_branch: z.literal("main"),
        head_sha: z.string().regex(/^[0-9a-f]{40}$/i),
        conclusion: z.string().nullable(),
        html_url: z.url(),
        created_at: z.iso.datetime({ offset: true }),
      }),
    })
    .parse(await Bun.file(process.env.GITHUB_EVENT_PATH ?? "").json());
  const token = process.env.GITHUB_TOKEN;
  if (!token) throw new Error("GITHUB_TOKEN is required");
  await mainAlert(
    {
      repository: payload.repository.full_name,
      workflow: payload.workflow_run.name,
      conclusion: payload.workflow_run.conclusion ?? "",
      sha: payload.workflow_run.head_sha,
      url: payload.workflow_run.html_url,
      date: payload.workflow_run.created_at,
    },
    token,
  );
}
