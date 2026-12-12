import { expect, test } from "bun:test";
import { diffLines } from "./diff.ts";

test("computes identical, inserted, deleted, and replaced lines", () => {
  const same = diffLines("a\nb", "a\nb");
  expect(same).toEqual({
    rows: [
      { kind: "same", leftNo: 1, rightNo: 1, text: "a" },
      { kind: "same", leftNo: 2, rightNo: 2, text: "b" },
    ],
    added: 0,
    removed: 0,
    unchanged: 2,
    truncated: false,
  });

  const changed = diffLines("keep\nold\ntail", "keep\nnew1\nnew2\ntail");
  expect(changed.added).toBe(2);
  expect(changed.removed).toBe(1);
  expect(changed.unchanged).toBe(2);
  expect(changed.truncated).toBe(false);
  expect(changed.rows.map((r) => `${r.kind}:${r.text}`)).toEqual([
    "same:keep",
    "remove:old",
    "add:new1",
    "add:new2",
    "same:tail",
  ]);
});

test("falls back safely on very large inputs without running O(M*N) DP", () => {
  const left = Array.from({ length: 700 }, (_, i) => `L-${i}`).join("\n");
  const right = Array.from({ length: 700 }, (_, i) => `R-${i}`).join("\n");
  const res = diffLines(left, right);
  expect(res.truncated).toBe(true);
  expect(res.removed).toBe(700);
  expect(res.added).toBe(700);
  expect(res.rows).toHaveLength(1400);
});
