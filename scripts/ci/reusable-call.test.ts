import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { type CallInputs, type CallMode, callMode } from "./reusable-call.ts";

type Fixture = { event: string; inputs: CallInputs; expect: CallMode };

test("the mode comes from the inputs, on a pull request with and without them", () => {
  const fixtures = JSON.parse(readFileSync(join(import.meta.dir, "fixtures/reusable-call.json"), "utf8")) as Fixture[];
  for (const fixture of fixtures)
    expect([fixture.event, callMode(fixture.inputs, fixture.event)]).toEqual([fixture.event, fixture.expect]);
});

test("an input that is present but inconsistent is refused before any checkout", () => {
  const ref = "a".repeat(40);
  const sha = "b".repeat(40);
  expect(callMode({ repository: "patrolworks/patrol", ref, cases: "omnipatrol" }, "pull_request")).toEqual({
    mode: "invalid",
    reason: "invalid module sha",
  });
  expect(
    callMode({ repository: "patrolworks/patrol", ref: "main", cases: "omnipatrol", omnipatrol: sha }, "pull_request"),
  ).toEqual({ mode: "invalid", reason: "invalid ref" });
});
