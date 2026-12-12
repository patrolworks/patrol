import { expect, test } from "bun:test";

test("a criterion answered by one group counts as one group, not a tie", async () => {
  const { buildRubricMatrix } = await import("./rubric");
  const matrix = buildRubricMatrix([
    { key: { "patrol.harness": "pi" }, scores: [{ name: "build.correctness", avg: 4, count: 2 }] },
    { key: { "patrol.harness": "codex" }, scores: [] },
  ] as unknown as Parameters<typeof buildRubricMatrix>[0]);
  expect(matrix.rows[0]?.criterion).toBe("build.correctness");
  expect(matrix.rows[0]?.scored).toBe(1);
  expect(matrix.rows[0]?.separates).toBe(false);
});
