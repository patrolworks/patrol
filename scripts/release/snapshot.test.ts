import { expect, test } from "bun:test";
import { emptyModules } from "./snapshot.ts";

test("a source snapshot carries no pin, and everything else of the registry stays", () => {
  const registry = JSON.stringify({
    release: { name: "1.0.0", modules: { omnipatrol: { sha: "abc" }, patrol: { sha: "def" } }, owner: "patrolworks" },
    tooling: { dir: "tooling" },
  });
  expect(JSON.parse(emptyModules(registry))).toEqual({
    release: { name: "1.0.0", modules: {}, owner: "patrolworks" },
    tooling: { dir: "tooling" },
  });
  expect(emptyModules(registry).endsWith("\n")).toBe(true);
  expect(() => emptyModules("{}")).toThrow("no release");
});
