import { expect, test } from "bun:test";
import { exerciseInstall, subsets } from "./scenario.ts";

test("the matrix covers base, each optional module, and all modules", () => {
  const choices = subsets(["a", "b", "c"]);
  expect(choices).toHaveLength(5);
  expect(choices).toContainEqual([]);
  expect(choices).toContainEqual(["a", "b", "c"]);
  expect(new Set(choices.map((item) => item.join(","))).size).toBe(5);
});

test("the installation is checked, idempotent, rotated and reinstalled with healthy peers", async () => {
  const calls: string[] = [];
  let token = "before";
  const selected = ["omnipatrol", "tracepatrol", "contextpatrol"];
  await exerciseInstall(selected, {
    async install(ids) {
      calls.push(`install:${ids.join(",")}`);
    },
    async firstUser() {
      calls.push("user");
    },
    async check() {
      calls.push("check");
    },
    async doctor() {
      calls.push("doctor");
    },
    snapshot() {
      calls.push("snapshot");
      return "same";
    },
    token() {
      return token;
    },
    async rotate(id) {
      calls.push(`rotate:${id}`);
      token = "after";
    },
    async remove(id) {
      calls.push(`remove:${id}`);
    },
  });
  expect(calls.slice(0, 7)).toEqual([
    "install:omnipatrol,tracepatrol,contextpatrol",
    "user",
    "check",
    "doctor",
    "snapshot",
    "install:omnipatrol,tracepatrol,contextpatrol",
    "snapshot",
  ]);
  expect(calls).toContain("rotate:tracepatrol");
  for (const id of selected) expect(calls).toContain(`remove:${id}`);
  expect(calls.filter((call) => call === "doctor")).toHaveLength(8);
});

test("a changed second installation is rejected", async () => {
  let n = 0;
  await expect(
    exerciseInstall([], {
      install: async () => {},
      firstUser: async () => {},
      check: async () => {},
      doctor: async () => {},
      snapshot: () => `${n++}`,
      token: () => "",
      rotate: async () => {},
      remove: async () => {},
    }),
  ).rejects.toThrow("changed");
});
