import { describe, expect, test } from "bun:test";
import type { CompareGroup } from "../api/types";
import type { T } from "../i18n";
import { deriveAlerts } from "./alerts";
import { formatUsd, MISSING } from "./format";
import { computeGroupKpis, summarizeGroups } from "./kpis";
import { computePareto } from "./pareto";
import { buildRubricMatrix } from "./rubric";

const baseGroup = (extra: Partial<CompareGroup> = {}): CompareGroup => ({
  key: { "patrol.harness": "claude" },
  executions: 4,
  failures: 1,
  inputTokens: 1000,
  outputTokens: 200,
  cacheReadTokens: 500,
  cacheWriteTokens: 100,
  cacheWrite1hTokens: null,
  reasoningTokens: 50,
  costUsd: 2.0,
  avgCostUsd: 0.5,
  reportedCostUsd: 1.8,
  unpriced: 0,
  avgDurationMs: 1000,
  p50DurationMs: 900,
  p95DurationMs: 1800,
  avgQueueMs: 200,
  toolCalls: 12,
  scores: [
    { name: "build.winner", avg: 0.5, count: 4 },
    { name: "build.eligible", avg: 0.75, count: 4 },
    { name: "build.tests", avg: 3.5, count: 4 },
  ],
  ...extra,
});

describe("analytics pure rules", () => {
  test("computes win rate, cache hit, cost per win and preserves missing as null", () => {
    const kpi = computeGroupKpis(baseGroup());
    expect(kpi.winRate).toBe(0.5);
    expect(kpi.eligibilityRate).toBe(0.75);
    expect(kpi.costPerWin).toBe(1);
    expect(kpi.cacheHitRate).toBe(0.5);
    expect(kpi.reasoningShare).toBe(0.25);

    const missing = computeGroupKpis(
      baseGroup({
        inputTokens: null,
        outputTokens: null,
        costUsd: null,
        avgCostUsd: null,
        scores: [],
      }),
    );
    expect(missing.winRate).toBeNull();
    expect(missing.costPerWin).toBeNull();
    expect(missing.cacheHitRate).toBeNull();
    expect(formatUsd(missing.costUsd)).toBe(MISSING);
  });

  test("summarizes multiple groups without turning unpriced cost into zero", () => {
    const total = summarizeGroups([
      baseGroup({ costUsd: null, unpriced: 4 }),
      baseGroup({
        key: { "patrol.harness": "codex" },
        costUsd: null,
        unpriced: 2,
      }),
    ]);
    expect(total.costUsd).toBeNull();
    expect(total.unpriced).toBe(6);
  });

  test("identifies Pareto frontier excluding missing coordinates", () => {
    const frontier = computePareto(
      [
        baseGroup({
          key: { "patrol.harness": "cheap-weak" },
          avgCostUsd: 0.2,
          scores: [{ name: "build.winner", avg: 0.2, count: 2 }],
        }),
        baseGroup({
          key: { "patrol.harness": "dominated" },
          avgCostUsd: 0.6,
          scores: [{ name: "build.winner", avg: 0.4, count: 2 }],
        }),
        baseGroup({
          key: { "patrol.harness": "best" },
          avgCostUsd: 0.5,
          scores: [{ name: "build.winner", avg: 0.8, count: 2 }],
        }),
        baseGroup({
          key: { "patrol.harness": "unpriced" },
          avgCostUsd: null,
        }),
      ],
      "avgCostUsd",
      "winRate",
    );
    expect(frontier).toHaveLength(3);
    expect(frontier.filter((p) => p.onFrontier).map((p) => p.label)).toEqual(["cheap-weak", "best"]);
  });

  test("rubric matrix flags separating criteria and sorts largest spread first", () => {
    const matrix = buildRubricMatrix([
      baseGroup({
        key: { "patrol.harness": "claude" },
        scores: [
          { name: "build.tests", avg: 4, count: 2 },
          { name: "build.style", avg: 4, count: 2 },
        ],
      }),
      baseGroup({
        key: { "patrol.harness": "codex" },
        scores: [
          { name: "build.tests", avg: 2, count: 2 },
          { name: "build.style", avg: 4, count: 2 },
        ],
      }),
    ]);
    expect(matrix.rows.map((r) => [r.criterion, r.separates])).toEqual([
      ["build.tests", true],
      ["build.style", false],
    ]);
  });

  test("derives deterministic alerts for unpriced, failures, tools and score drops", () => {
    const alerts = deriveAlerts(
      {
        groups: [baseGroup({ failures: 2, executions: 4, unpriced: 1 })],
        tools: [
          {
            key: { "gen_ai.tool.name": "Bash" },
            calls: 10,
            errors: 3,
            executions: 4,
            avgDurationMs: 500,
            p50DurationMs: 400,
            p95DurationMs: 900,
            totalDurationMs: 5000,
          },
        ],
        trends: [
          {
            key: { "patrol.harness": "claude" },
            points: [
              {
                time: "2026-11-28T00:00:00Z",
                executions: 2,
                failures: 0,
                inputTokens: 10,
                outputTokens: 2,
                cacheReadTokens: 0,
                cacheWriteTokens: 0,
                reasoningTokens: 0,
                costUsd: 0.1,
                unpriced: 0,
                avgDurationMs: 100,
                p95DurationMs: 100,
                avgScore: 0.9,
                scoreCount: 2,
              },
              {
                time: "2026-11-28T01:00:00Z",
                executions: 2,
                failures: 1,
                inputTokens: 10,
                outputTokens: 2,
                cacheReadTokens: 0,
                cacheWriteTokens: 0,
                reasoningTokens: 0,
                costUsd: 0.1,
                unpriced: 0,
                avgDurationMs: 100,
                p95DurationMs: 100,
                avgScore: 0.4,
                scoreCount: 2,
              },
            ],
          },
        ],
      },
      ((key: string) => key) as unknown as T,
    );
    expect(alerts.map((a) => a.severity)).toEqual(["info", "error", "warn", "warn"]);
  });
});
