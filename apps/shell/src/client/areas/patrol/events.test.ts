import { expect, test } from "bun:test";
import { formatLines, type Line, summarizeEvents } from "./events.ts";

test("joins text deltas and keeps tool events separate", () => {
  const make = (seq: number, kind: string, payload: string): Line => ({
    execution_id: "run",
    seq,
    kind,
    payload,
    received_at: 0,
  });
  const sample = [
    make(1, "delta", JSON.stringify({ assistantMessageEvent: { delta: "Olá" } })),
    make(2, "delta", JSON.stringify({ assistantMessageEvent: { delta: " mundo" } })),
    make(3, "tool", "command"),
  ];
  expect(formatLines(sample)).toBe("[delta] Olá mundo\n[tool] command");
  expect(summarizeEvents(sample)).toMatchObject([
    { executionId: "run", kindLabel: "response", text: "Olá mundo", tone: "neutral" },
    { executionId: "run", kindLabel: "tool", text: "command", tone: "accent" },
  ]);
});
