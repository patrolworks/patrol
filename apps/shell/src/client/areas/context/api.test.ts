import { afterEach, expect, test } from "bun:test";
import { listRepositories, listSnapshots, readDocument, readSnapshot, repositoryPath } from "./api.ts";

const original = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = original;
});

function mock(make: () => Response): string[] {
  const calls: string[] = [];
  globalThis.fetch = (async (input: string | URL | Request) => {
    calls.push(String(input));
    return make();
  }) as typeof fetch;
  return calls;
}

test("the client encodes every repository segment and every parameter", async () => {
  expect(repositoryPath("example/project")).toBe("example/project");
  expect(repositoryPath("owner/my repo")).toBe("owner/my%20repo");

  const listed = mock(() => Response.json({ repositories: [] }));
  expect(await listRepositories()).toEqual({ repositories: [] });

  const page = mock(() => Response.json({ snapshots: [], next: null }));
  expect(await listSnapshots("example/project", null)).toEqual({
    snapshots: [],
    next: null,
  });
  await listSnapshots("example/project", "next-page");

  const detail = mock(() => Response.json({ sha: "a".repeat(40), at: "", summary: {}, documents: [] }));
  await readSnapshot("example/project", "a".repeat(40));

  const document = mock(
    () =>
      new Response("export const x=1;", {
        headers: { "content-type": "text/plain; charset=utf-8" },
      }),
  );
  expect(await readDocument("example/project", "a".repeat(40), "src/main.ts")).toBe("export const x=1;");

  const base = "/api/context/repositories/example/project";
  expect(listed).toEqual(["/api/context/repositories"]);
  expect(page).toEqual([`${base}/snapshots?limit=20`, `${base}/snapshots?limit=20&cursor=next-page`]);
  expect(detail).toEqual([`${base}/snapshots/${"a".repeat(40)}`]);
  expect(document).toEqual([`${base}/snapshots/${"a".repeat(40)}/documents?path=src%2Fmain.ts`]);
});

test("an error response becomes an ApiError that keeps its code", async () => {
  mock(() =>
    Response.json({ error: { code: "repository_not_found", message: "Repository unavailable" } }, { status: 404 }),
  );
  await expect(listRepositories()).rejects.toMatchObject({
    status: 404,
    code: "repository_not_found",
  });
});
