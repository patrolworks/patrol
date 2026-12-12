import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  formatDateTime,
  formatDecimal,
  formatDurationMs,
  formatInt,
  formatUsd,
  MISSING,
  measuredDuration,
  setFormatLocale,
} from "./analytics/format";
import { buildRubricMatrix } from "./analytics/rubric";
import { buildWaterfall } from "./analytics/waterfall";
import type { CompareGroup } from "./api/types";
import { RubricHeatmap } from "./charts/RubricHeatmap";
import { SpanWaterfall } from "./charts/SpanWaterfall";
import { TimeSeriesChart } from "./charts/TimeSeriesChart";
import { DataTable } from "./components/DataTable";
import { StatCard } from "./components/StatCard";
import { I18nProvider } from "./i18n/index";
import { MemoriesPage, MemoryList } from "./pages/MemoriesPage";
import { SessionDetailPage } from "./pages/SessionDetailPage";

const render = (node: ReactNode): string => renderToStaticMarkup(<I18nProvider>{node}</I18nProvider>);

describe("SSR safety and null honesty", () => {
  test("escapes untrusted telemetry text across tables, rubrics and waterfall", () => {
    const xss = '<img src=x onerror="alert(1)">';
    const group: CompareGroup = {
      key: { "patrol.harness": xss },
      executions: 2,
      failures: 0,
      inputTokens: null,
      outputTokens: null,
      cacheReadTokens: null,
      cacheWriteTokens: null,
      cacheWrite1hTokens: null,
      reasoningTokens: null,
      costUsd: null,
      avgCostUsd: null,
      reportedCostUsd: null,
      unpriced: 2,
      avgDurationMs: 100,
      p50DurationMs: 100,
      p95DurationMs: 100,
      avgQueueMs: null,
      toolCalls: 1,
      scores: [{ name: `<script>${xss}</script>`, avg: 3.5, count: 2 }],
    };

    const html = render(
      <div>
        <StatCard
          label="Custo"
          value={formatUsd(group.costUsd)}
          badge={{
            text: `partial · ${group.unpriced} without price`,
            tone: "warn",
          }}
        />
        <DataTable
          rows={[group]}
          rowKey={() => "row-1"}
          columns={[
            {
              id: "h",
              label: "Harness",
              render: (r) => r.key["patrol.harness"] ?? MISSING,
            },
          ]}
        />
        <RubricHeatmap matrix={buildRubricMatrix([group])} />
        <SpanWaterfall
          nodes={
            buildWaterfall(
              [
                {
                  traceId: "t1",
                  spanId: "s1",
                  parentSpanId: null,
                  name: xss,
                  kind: "CLIENT",
                  operation: "invoke_agent",
                  agentName: xss,
                  providerName: null,
                  requestModel: null,
                  responseModel: null,
                  finishReasons: [],
                  serviceName: "patrol",
                  environment: null,
                  startedAt: "2026-11-28T00:00:00Z",
                  endedAt: "2026-11-28T00:00:01Z",
                  status: "OK",
                  statusMessage: null,
                  errorType: null,
                  usage: {
                    input: null,
                    output: null,
                    cacheRead: null,
                    cacheWrite: null,
                    cacheWrite1h: null,
                    reasoning: null,
                  },
                  costUsd: null,
                  pricingVersion: null,
                  reportedCostUsd: null,
                  attributes: { "patrol.harness": xss },
                  resourceAttributes: {},
                  events: [],
                },
              ],
              [],
              [],
            ).nodes
          }
          selectedSpanId="s1"
          onSelect={() => {}}
        />
      </div>,
    );

    expect(html).not.toContain("<img ");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;img src=x");
    // A value that is not there is one dash, with the reason in its tooltip.
    expect(MISSING).toBe("\u2014");
    expect(html).toContain(MISSING);
    expect(html).toContain("partial · 2 without price");
  });
});

test("memories page renders documents without index columns", () => {
  const html = render(
    <MemoryList
      memories={[
        {
          documentId: "doc-1",
          content: "a lesson",
          context: "",
          tags: ["phase:plan"],
          occurredAt: "2026-12-04T00:00:00Z",
          sessionId: null,
          revision: 1,
        },
      ]}
    />,
  );
  expect(html).toContain("a lesson");
  expect(html).not.toContain("index");
});

function withLocale(locale: string, run: () => void): void {
  const store = new Map<string, string>([["patrol-locale", locale]]);
  const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => store.set(key, value),
    },
  });
  try {
    run();
  } finally {
    if (original) Object.defineProperty(globalThis, "localStorage", original);
    else delete (globalThis as { localStorage?: unknown }).localStorage;
  }
}

test("session detail renders in pt-BR with Portuguese labels and pt-BR dates", () => {
  withLocale("pt-BR", () => {
    const html = render(
      <SessionDetailPage
        scope="repo-a"
        sessionId="s-1"
        refreshTick={0}
        onBack={() => {}}
        onUnauthorized={() => {}}
        onLoadingChange={() => {}}
      />,
    );
    expect(html).toContain("Sessão");
    expect(html).toContain("Inspetor do Span");
    expect(html).toContain("← Voltar às sessões");
    const iso = "2026-01-02T03:04:00Z";
    const expected = new Intl.DateTimeFormat("pt-BR", {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(new Date(iso));
    expect(formatDateTime(iso)).toBe(expected);
  });
});

test("chart axis uses the active locale's number format", () => {
  withLocale("pt-BR", () => {
    const html = render(
      <TimeSeriesChart
        title="t"
        series={[
          {
            id: "s",
            label: "s",
            points: [
              { time: "2026-01-01T00:00:00Z", value: 1000 },
              { time: "2026-01-02T00:00:00Z", value: 0 },
            ],
          },
        ]}
        formatY={formatInt}
      />,
    );
    expect(html).toContain("1.000");
    expect(html).not.toContain("1,000");
  });
});

test("memories opens on the first repository, with its own selector instead of a warning", () => {
  const filters = {
    scopes: ["patrol-acme_api", "patrol-acme_web"],
    window: "7d" as const,
    harness: "",
    model: "",
    stage: "",
  };
  const html = renderToStaticMarkup(
    <I18nProvider>
      <MemoriesPage filters={filters} refreshTick={0} onUnauthorized={() => {}} onLoadingChange={() => {}} />
    </I18nProvider>,
  );
  expect(html).not.toContain("Select exactly one scope");
  // With no memory anywhere, the page shows the step that makes one appear and hides the filters.
  expect(html).toContain("No memory found");
  expect(html).not.toContain("<select");
});

test("a value that is not there is one dash with the reason, and decimals follow the screen's locale", () => {
  const rows = [{ harness: "claude", tools: null }];
  const table = () =>
    renderToStaticMarkup(
      <I18nProvider>
        <DataTable
          rows={rows}
          columns={[
            { id: "harness", label: "Agent", render: (row) => row.harness },
            { id: "tools", label: "Tools", numeric: true, render: (row) => formatDecimal(row.tools) },
          ]}
          rowKey={(row) => row.harness}
        />
      </I18nProvider>,
    );
  const english = table();
  expect(english).toContain("\u2014");
  expect(english).toContain("There is not enough data yet for this value.");
  // One decimal, in the notation of the screen: an English table never shows a Portuguese comma.
  expect(formatDecimal(7.25)).toBe("7.3");
  setFormatLocale("pt-BR");
  expect(formatDecimal(7.25)).toBe("7,3");
  setFormatLocale("en");
  // Money keeps two decimals, and four under one cent.
  expect(formatUsd(1.5)).toBe("$1.50");
  expect(formatUsd(0.004)).toBe("$0.0040");
});

test("a duration nobody measured is a dash with the reason, and a decimal follows the screen's locale", () => {
  // A tool with calls and no timing answers nothing at all: it is not a zero.
  expect(formatDurationMs(measuredDuration(0))).toBe(MISSING);
  expect(formatDurationMs(measuredDuration(null))).toBe(MISSING);
  expect(formatDurationMs(measuredDuration(250))).toBe("250 ms");
  // One formatter for every decimal of the screen: the same value never shows a comma in an English table.
  setFormatLocale("en");
  expect(formatDecimal(14.75)).toBe("14.8");
  setFormatLocale("pt-BR");
  expect(formatDecimal(14.75)).toBe("14,8");
  setFormatLocale("en");
});

test("no stage is painted as failed, because the run does not say which one failed", () => {
  // The stepper draws the stages and no colour: the run's own chip is where the errors are counted.
  const source = readFileSync(join(import.meta.dir, "pages/SessionsPage.tsx"), "utf8");
  expect(source).toContain("orderedStages(s.stages)");
  expect(source).not.toContain("step failed");
});
