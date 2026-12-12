/**
 * The known totals of the fixture, worked out by hand before any screen: 1 run, 14 executions, 4 agents, 2 failed
 * executions, 6 tool errors, 2 executions without a price, and one agent under five executions.
 */
import { expect, test } from "bun:test";
import { comparisonChip, isSmallBase, share, shareText, totalsOf } from "./honesty";

/**
 * The fixture of the critique: one run, 14 executions in 4 agents (claude 4, codex 4, pi 4, agy 2), two failed
 * executions (pi and agy), six tool errors (four in pi, two in agy), two executions without a price (claude and codex).
 */
const row = (agent: string, failed: boolean, toolErrors: number, priced: boolean) => ({
  run: "P-1",
  agent,
  failed,
  toolErrors,
  priced,
});
const fixture = [
  row("claude", false, 0, true),
  row("claude", false, 0, true),
  row("claude", false, 0, true),
  row("claude", false, 0, false),
  row("codex", false, 0, true),
  row("codex", false, 0, true),
  row("codex", false, 0, true),
  row("codex", false, 0, false),
  row("pi", true, 1, true),
  row("pi", false, 1, true),
  row("pi", false, 1, true),
  row("pi", false, 1, true),
  row("agy", true, 1, true),
  row("agy", false, 1, true),
];

test("the fixture totals are the numbers every screen must agree on", () => {
  expect(totalsOf(fixture)).toEqual({
    runs: 1,
    executions: 14,
    agents: 4,
    failedExecutions: 2,
    toolErrors: 6,
    unpricedExecutions: 2,
  });
});

test("a small base shows a count, never a percentage", () => {
  const small = share(1, 2);
  expect(small).toEqual({ kind: "count", part: 1, whole: 2 });
  expect(isSmallBase(small)).toBe(true);
  expect(shareText(small, (rate) => `${(rate * 100).toFixed(1)}%`)).toBe("1 of 2");
  // Five is enough for a rate, and zero has no rate at all.
  expect(shareText(share(1, 5), (rate) => `${(rate * 100).toFixed(1)}%`)).toBe("20.0%");
  expect(shareText(share(0, 0), (rate) => `${rate}`)).toBe("\u2014");
});

test("one group is not a tie", () => {
  expect(comparisonChip(1)).toBe("one-group");
  expect(comparisonChip(0)).toBe("none");
  expect(comparisonChip(3)).toBe("tie");
});
