import { expect, test } from "bun:test";
import { overflows } from "./tabs-fade";

test("the fade of the tabs only exists when something is past the border", () => {
  expect(overflows(320, 900)).toBe(false);
  expect(overflows(900, 900)).toBe(false);
  // Rounding: the row is as wide as its box, and nothing is hidden.
  expect(overflows(901, 900)).toBe(false);
  expect(overflows(1200, 900)).toBe(true);
});
