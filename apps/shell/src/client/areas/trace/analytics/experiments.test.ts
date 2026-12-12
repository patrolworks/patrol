import { describe, expect, test } from "bun:test";
import type { CompareGroup } from "../api/types";
import { compareArms } from "./experiments";

const arm = (extra: Partial<CompareGroup>): CompareGroup => ({
  key: {},
  executions: 10,
  failures: 0,
  inputTokens: 1000,
  outputTokens: 200,
  cacheReadTokens: 0,
  cacheWriteTokens: 0,
  cacheWrite1hTokens: null,
  reasoningTokens: 0,
  costUsd: 1,
  avgCostUsd: 0.1,
  reportedCostUsd: null,
  unpriced: 0,
  avgDurationMs: 1000,
  p50DurationMs: 900,
  p95DurationMs: 1500,
  avgQueueMs: null,
  toolCalls: 20,
  scores: [{ name: "build.winner", avg: 0.5, count: 10 }],
  ...extra,
});

describe("experiments A/B delta", () => {
  test("computes deltas, token ratio and small sample flag", () => {
    const res = compareArms(
      [arm({ executions: 10 })],
      [
        arm({
          executions: 12,
          inputTokens: 1500,
          outputTokens: 300,
          costUsd: 1.8,
          p95DurationMs: 1200,
          toolCalls: 12,
          scores: [{ name: "build.winner", avg: 0.75, count: 12 }],
        }),
      ],
    );
    expect(res.smallSampleWarning).toBe(false);
    expect(res.deltaWinRate).toBeCloseTo(0.25);
    expect(res.tokenRatioBoverA).toBeCloseTo(1.5);
    expect(res.deltaP95DurationMs).toBe(-300);
    expect(res.deltaToolsPerExec).toBe(-1);
  });

  test("flags small samples and keeps missing ratios null", () => {
    const res = compareArms([arm({ executions: 3, inputTokens: null, outputTokens: null })], [arm({ executions: 4 })]);
    expect(res.smallSampleWarning).toBe(true);
    expect(res.tokenRatioBoverA).toBeNull();
  });
});
