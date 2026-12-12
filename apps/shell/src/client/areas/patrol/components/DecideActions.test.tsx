import { expect, test } from "bun:test";
import { render } from "../test-render.tsx";
import type { ProposalView } from "../types.ts";
import { DecideActions, outcomeKey } from "./DecideActions.tsx";

const pendingProposal = (overrides: Partial<ProposalView> = {}): ProposalView => ({
  card: "P-2",
  repo: "owner/demo",
  title: "Add retry test coverage",
  body: "## Problem\nMissing test",
  state: "idle",
  decision: "pending",
  decidedReason: null,
  runId: 1,
  issueUrl: null,
  createdAt: 1_700_000_000,
  updatedAt: 1_700_000_000,
  ...overrides,
});

test("renders no decision buttons for viewer sessions", () => {
  expect(render(<DecideActions proposal={pendingProposal()} onDecided={() => {}} />, { role: "viewer" })).toBe("");
});

test("renders no decision buttons for proposals already started or discarded", () => {
  expect(
    render(<DecideActions proposal={pendingProposal({ decision: "started" })} onDecided={() => {}} />, {
      role: "operator",
    }),
  ).toBe("");
  expect(
    render(<DecideActions proposal={pendingProposal({ decision: "discarded" })} onDecided={() => {}} />, {
      role: "operator",
    }),
  ).toBe("");
});

test("renders Start and Discard buttons for a pending proposal with operator session", () => {
  const html = render(<DecideActions proposal={pendingProposal()} onDecided={() => {}} />, { role: "operator" });
  expect(html).toContain(">Start</button>");
  expect(html).toContain(">Discard</button>");
});

test("caps the discard reason input at 500 characters", () => {
  const html = render(
    <DecideActions proposal={pendingProposal()} initialConfirmDiscard={true} onDecided={() => {}} />,
    { role: "operator" },
  );
  expect(html.toLowerCase()).toContain('maxlength="500"');
  expect(html).toContain("Confirm discard");
  expect(html).toContain("Cancel");
});

test("maps bridge outcomes to i18n keys", () => {
  expect(outcomeKey("started")).toBe("patrol.improvePage.started");
  expect(outcomeKey("discarded")).toBe("patrol.improvePage.discarded");
  expect(outcomeKey("ignored")).toBe("patrol.improvePage.ignored");
  expect(outcomeKey("ignored: duplicate")).toBe("patrol.improvePage.ignored");
  expect(outcomeKey("")).toBe("patrol.improvePage.ignored");
  expect(outcomeKey(null)).toBe("patrol.improvePage.ignored");
});
