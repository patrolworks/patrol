import { expect, test } from "bun:test";
import { dailyBars, daysBetween, latestTime } from "./daily";

const series = [
  { id: "a", label: "agy", points: [{ time: "2026-12-08T10:00:00.000Z", value: 2 }] },
  { id: "b", label: "codex", points: [{ time: "2026-12-08T11:00:00.000Z", value: 3 }] },
];

test("one bar per day of the window, the empty days at zero", () => {
  const days = daysBetween("2026-12-06T00:00:00.000Z", "2026-12-08T23:00:00.000Z");
  expect(days).toEqual(["2026-12-06", "2026-12-07", "2026-12-08"]);
  const bars = dailyBars(series, days);
  expect(bars.map((bar) => bar.total)).toEqual([0, 0, 5]);
  expect(bars[2]?.segments.map((segment) => [segment.label, segment.value])).toEqual([
    ["agy", 2],
    ["codex", 3],
  ]);
  // The empty day still carries its series, at zero: the bar is drawn, not skipped.
  expect(bars[0]?.segments.map((segment) => segment.value)).toEqual([0, 0]);
});

test("data through is the most recent point of any series", () => {
  expect(latestTime(series)).toBe("2026-12-08T11:00:00.000Z");
  expect(latestTime([])).toBeNull();
});
