import { expect, test } from "bun:test";
import trace from "./areas/trace/index.ts";
import { matchRoute } from "./router.ts";

test("trace exposes six read screens, with the session identifiers encoded", () => {
  expect(trace.backend).toBe("tracepatrol");
  expect(trace.routes.map((route) => route.path)).toEqual([
    "/trace",
    "/trace/sessions",
    "/trace/compare",
    "/trace/tools",
    "/trace/memories",
    "/trace/sessions/:scope/:id",
  ]);
  const detail = trace.routes.find((route) => route.path === "/trace/sessions/:scope/:id");
  expect(detail && matchRoute(detail.path, "/trace/sessions/demo/a%2Fb")).toEqual({ scope: "demo", id: "a/b" });
  expect(trace.nav.every((entry) => entry.path.startsWith("/trace"))).toBe(true);
});

test("the tabs keep the session path the OmniPatrol links to, and compare is one page", () => {
  const paths = trace.nav.map((entry) => entry.path);
  // The route of the runs does not change: the cards of the OmniPatrol link to `/trace/sessions`.
  expect(paths).toContain("/trace/sessions");
  // Arena and Experiments are one page with two modes; their own routes are gone.
  expect(paths).toContain("/trace/compare");
  expect(paths).not.toContain("/trace/arena");
  expect(paths).not.toContain("/trace/experiments");
  expect(trace.routes.some((route) => route.path === "/trace/experiments")).toBe(false);
});
