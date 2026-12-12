import { expect, test } from "bun:test";
import { MODULES } from "../../deploy/plan.ts";
import { MODULES_WAIT, modulesOf, REQUIRED_ENV, refusal } from "./local.ts";

/** What a CI job hands over. A hand run has to carry it, and only the names are ever printed. */
const credentials = Object.fromEntries(REQUIRED_ENV.map((name) => [name, "given"]));
const hand = { PATROL_E2E_RUNNER: "ci", ...credentials };
const hosted = { CI: "true", GITHUB_ACTIONS: "true", RUNNER_TEMP: "/tmp/runner", RUNNER_ENVIRONMENT: "github-hosted" };
const selfHosted = { ...hosted, RUNNER_ENVIRONMENT: "self-hosted" };

test("the target names the modules of the matrix", () => {
  expect(modulesOf("base")).toEqual([]);
  expect(modulesOf("all")).toEqual(MODULES.filter((id) => id !== "patrol"));
  expect(modulesOf("tracepatrol")).toEqual(["tracepatrol"]);
  expect(() => modulesOf("patrol")).toThrow("unknown target patrol");
  expect(() => modulesOf("nope")).toThrow("unknown target nope");
});

test("a hand run is refused for every user but the CI one", () => {
  expect(refusal("base", "ci", hand)).toBe(null);
  for (const user of ["server", "runner", "root"]) {
    const refused = refusal("base", user, hand) ?? "";
    expect([user, refused]).toEqual([user, expect.stringContaining("only as the ci user")]);
    // The message says who this process is, and what would be destroyed: the daemon of an installation in use.
    expect([user, refused]).toEqual([user, expect.stringContaining(`and this process is ${user}`)]);
    expect([user, refused]).toEqual([user, expect.stringContaining("recreate and remove that installation")]);
  }
  // Saying the word is not enough: the user has to be the CI one as well.
  expect(refusal("base", "server", { PATROL_E2E_RUNNER: "ci", ...credentials }) ?? "").toContain("only as the ci user");
  // And the CI user outside a job, without the word, is refused too.
  expect(refusal("base", "ci", credentials) ?? "").toContain("only as the ci user");
});

test("the CI job itself still runs, hosted or on the family's own runner", () => {
  expect(refusal("base", "runner", { ...hosted, ...credentials })).toBe(null);
  expect(refusal("base", "ci", { ...selfHosted, ...credentials })).toBe(null);
  // A self-hosted runner as anybody else is a machine with an installation on it.
  expect(refusal("base", "server", { ...selfHosted, ...credentials }) ?? "").toContain("only as the ci user");
});

test("the module cases wait for ports an installation can choose", () => {
  for (const target of ["all", "omnipatrol", "tracepatrol", "contextpatrol"])
    expect(refusal(target, "ci", hand)).toBe(`install-e2e:local ${target}: ${MODULES_WAIT}`);
  // The base chooses both of its ports, so it does not wait for anything.
  expect(refusal("base", "ci", hand)).toBe(null);
});

test("a hand run says what it is missing, by name and never by value", () => {
  const refused = refusal("base", "ci", { PATROL_E2E_RUNNER: "ci", PATROL_CI_APP_ID: "123456" }) ?? "";
  expect(refused).toContain("PATROL_CI_GIT_TOKEN");
  expect(refused).toContain("PATROL_CI_PATROL_SHA");
  // What is there is not listed, and no value is ever printed.
  expect(refused).not.toContain("PATROL_CI_APP_ID");
  expect(refused).not.toContain("123456");
});
