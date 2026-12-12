import { describe, expect, test } from "bun:test";
import { linearScale, numericExtent, seriesColorFor, seriesColors, splitSegments } from "./scale";

describe("chart scales", () => {
  test("splits line segments on null values instead of connecting across gaps", () => {
    const segs = splitSegments([
      { x: 1, y: 10 },
      { x: 2, y: 20 },
      { x: 3, y: null },
      { x: 4, y: 40 },
    ]);
    expect(segs).toEqual([
      [
        { x: 1, y: 10 },
        { x: 2, y: 20 },
      ],
      [{ x: 4, y: 40 }],
    ]);
  });

  test("handles flat or empty domains safely", () => {
    expect(numericExtent([null, null])).toEqual([0, 1]);
    expect(numericExtent([5, 5], true)).toEqual([0, 5]);
    expect(numericExtent([5, 5], false)).toEqual([4, 6]);
    const scale = linearScale(0, 10, 100, 0);
    expect(scale(0)).toBe(100);
    expect(scale(5)).toBe(50);
    expect(scale(10)).toBe(0);
  });
});

test("two agents of the same chart never get the same colour, and one keeps its colour alone", () => {
  const together = seriesColors(["agy", "codex"]);
  expect(together.get("agy")).not.toBe(together.get("codex"));
  // The same agent alone keeps the colour it has in the other charts of the app.
  expect(seriesColors(["codex"]).get("codex")).toBe(seriesColorFor("codex"));
  // Many series still all differ.
  const many = seriesColors(["claude", "codex", "pi", "agy", "opencode", "grok"]);
  expect(new Set(many.values()).size).toBe(6);
});
