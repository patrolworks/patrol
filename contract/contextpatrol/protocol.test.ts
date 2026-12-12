import { expect, test } from "bun:test";
import { contextRequest, contextResponse, mirrorPath, renderContext } from "./protocol.ts";

const base = {
  repository: "acme/app",
  commitSha: "a".repeat(40),
  task: "t",
  maxBytes: 4096,
};

test("codebase request requires a profile", () => {
  expect(contextRequest.safeParse({ ...base }).success).toBe(false);
  expect(contextRequest.parse({ ...base, profile: "review" }).profile).toBe("review");
});

test("a response must declare coverage, and the rendering states it", () => {
  const response = {
    commitSha: "a".repeat(40),
    files: [],
    imports: [],
    truncated: false,
  };
  expect(contextResponse.safeParse(response).success).toBe(false);
  const parsed = contextResponse.parse({
    ...response,
    coverage: { graph: ["python"], lexical: ["java"] },
  });
  expect(renderContext(parsed)).toContain("Coverage: import graph for python; lexical only for java.");
});

test("mirror path of a repository", () => {
  expect(mirrorPath("/m", "acme/app.web")).toBe("/m/acme__app.web.git");
});
