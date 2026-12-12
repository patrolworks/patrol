import { expect, test } from "bun:test";
import context from "./areas/context/index.ts";
import { matchRoute } from "./router.ts";

const sha = "a".repeat(40);

test("context exposes three read screens over the contextpatrol backend", () => {
  expect(context.id).toBe("context");
  expect(context.backend).toBe("contextpatrol");
  expect(context.routes.map((route) => route.path)).toEqual([
    "/context",
    "/context/repositories/:owner/:name",
    "/context/repositories/:owner/:name/snapshots/:sha",
  ]);
  expect(context.nav).toEqual([
    { label: "context.nav.repositories", hint: "context.nav.repositoriesHint", path: "/context", order: 10 },
  ]);
  expect(Object.keys(context.messages).sort()).toEqual(["en", "pt-BR"]);
});

test("a repository is two decoded segments and a snapshot carries its sha", () => {
  const [, repository, snapshot] = context.routes;
  expect(matchRoute(repository!.path, "/context/repositories/example/project")).toEqual({
    owner: "example",
    name: "project",
  });
  expect(matchRoute(snapshot!.path, `/context/repositories/example/project/snapshots/${sha}`)).toEqual({
    owner: "example",
    name: "project",
    sha,
  });
  expect(matchRoute(repository!.path, `/context/repositories/example/project/snapshots/${sha}`)).toBeNull();
});
