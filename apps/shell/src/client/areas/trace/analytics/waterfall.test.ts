import { describe, expect, test } from "bun:test";
import type { SessionSpan } from "../api/types";
import { buildWaterfall } from "./waterfall";

const makeSpan = (extra: Partial<SessionSpan>): SessionSpan => ({
  traceId: "t1",
  spanId: "s1",
  parentSpanId: null,
  name: "invoke_workflow patrol-build",
  kind: "INTERNAL",
  operation: "invoke_workflow",
  agentName: "patrol-build",
  providerName: null,
  requestModel: null,
  responseModel: null,
  finishReasons: [],
  serviceName: "patrol",
  environment: null,
  startedAt: "2026-11-28T00:00:00.000Z",
  endedAt: "2026-11-28T00:00:10.000Z",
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
  attributes: {},
  resourceAttributes: {},
  events: [],
  ...extra,
});

describe("waterfall builder", () => {
  test("orders workflow -> agent -> tool hierarchy and attaches logs/evaluations", () => {
    const timeline = buildWaterfall(
      [
        makeSpan({
          spanId: "tool-1",
          parentSpanId: "agent-1",
          name: "execute_tool Bash",
          operation: "execute_tool",
          startedAt: "2026-11-28T00:00:03.000Z",
          endedAt: "2026-11-28T00:00:05.000Z",
        }),
        makeSpan({
          spanId: "wf-1",
          events: [
            {
              name: "patrol.selection",
              time: "2026-11-28T00:00:10.000Z",
              attributes: {
                "patrol.selection.winner_slot": "A",
                "patrol.selection.tie_rule": "fewer tokens",
                "patrol.attempt": "1",
              },
            },
          ],
        }),
        makeSpan({
          spanId: "agent-1",
          parentSpanId: "wf-1",
          name: "invoke_agent developer",
          operation: "invoke_agent",
          startedAt: "2026-11-28T00:00:01.000Z",
          endedAt: "2026-11-28T00:00:09.000Z",
        }),
      ],
      [
        {
          id: "l1",
          time: "2026-11-28T00:00:09.000Z",
          eventName: "gen_ai.client.invoke_agent.exception",
          severityNumber: 13,
          severityText: "ERROR",
          body: "timeout",
          traceId: "t1",
          spanId: "agent-1",
          attributes: {},
        },
      ],
      [
        {
          name: "build.tests",
          score: 4,
          label: null,
          explanation: "all green",
          time: "2026-11-28T00:00:10.000Z",
          traceId: "t1",
          spanId: "agent-1",
          responseId: null,
        },
      ],
    );

    expect(timeline.nodes.map((n) => [n.span.spanId, n.depth])).toEqual([
      ["wf-1", 0],
      ["agent-1", 1],
      ["tool-1", 2],
    ]);
    expect(timeline.nodes[0]?.selections).toEqual([{ winnerSlot: "A", tieRule: "fewer tokens", attempt: "1" }]);
    expect(timeline.nodes[1]?.evaluations).toHaveLength(1);
    expect(timeline.nodes[1]?.logs).toHaveLength(1);
  });
});
