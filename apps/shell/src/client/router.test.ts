import { expect, test } from "bun:test";
import { matchRoute } from "./router.ts";

test("a literal route matches only itself", () => {
  expect(matchRoute("/trace/overview", "/trace/overview")).toEqual({});
  expect(matchRoute("/trace/overview", "/trace/arena")).toBeNull();
  expect(matchRoute("/trace/overview", "/trace/overview/extra")).toBeNull();
});

test("a :name segment captures one decoded segment, so an id may contain a slash", () => {
  expect(matchRoute("/trace/sessions/:scope/:id", "/trace/sessions/acme/s-1")).toEqual({ scope: "acme", id: "s-1" });
  expect(matchRoute("/trace/sessions/:scope/:id", "/trace/sessions/acme/a%2Fb%20c")).toEqual({
    scope: "acme",
    id: "a/b c",
  });
});

test("a parameter is never empty, never spans segments and never takes a bad encoding", () => {
  expect(matchRoute("/trace/sessions/:scope/:id", "/trace/sessions/acme/")).toBeNull();
  expect(matchRoute("/trace/sessions/:scope/:id", "/trace/sessions/acme")).toBeNull();
  expect(matchRoute("/trace/sessions/:scope/:id", "/trace/sessions/acme/a/b")).toBeNull();
  expect(matchRoute("/trace/sessions/:scope/:id", "/trace/sessions/acme/%E0%A4%A")).toBeNull();
});
