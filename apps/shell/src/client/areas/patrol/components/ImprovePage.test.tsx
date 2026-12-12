import { expect, test } from "bun:test";
import type { ImproveView } from "../api.ts";
import { en } from "../i18n/en.ts";
import { ptBR } from "../i18n/pt-BR.ts";
import { render } from "../test-render.tsx";
import type { ProposalView } from "../types.ts";
import { ImprovePage } from "./ImprovePage.tsx";

const proposal = (overrides: Partial<ProposalView> = {}): ProposalView => ({
  card: "P-2",
  repo: "owner/demo",
  title: "Add retry test coverage",
  body: [
    "## Problem",
    "Retry handling lacks a test for transient errors.",
    "",
    "## Proposed change",
    "Add a focused test for retry backoff.",
    "",
    "## Acceptance criteria",
    "- Retries stop after max attempts",
    "- No behavior change in production code",
    "",
    "## Evidence",
    "[retry module](https://github.com/owner/demo/blob/abc123/src/retry.ts#L12)",
    "",
    "## Size and risk",
    "Small test-only change; low risk.",
  ].join("\n"),
  state: "idle",
  decision: "pending",
  decidedReason: null,
  runId: 4,
  issueUrl: "https://github.com/owner/demo/issues/42",
  createdAt: 1_700_000_000,
  updatedAt: 1_700_000_100,
  ...overrides,
});

const sampleView = (overrides: Partial<ImproveView> = {}): ImproveView => ({
  repositories: ["owner/demo"],
  runs: [
    {
      id: 4,
      repo: "owner/demo",
      state: "done",
      source: "api",
      requestedBy: "operator",
      focus: "tests",
      outcome: "proposed",
      reason: null,
      cardId: "P-2",
      createdAt: 1_700_000_000,
      updatedAt: 1_700_000_050,
    },
  ],
  proposals: [proposal()],
  ...overrides,
});

test("renders a pending proposal in the queue and all five detail sections with HTTPS evidence links", () => {
  const html = render(<ImprovePage initialView={sampleView()} onOpenCard={() => {}} />);
  expect(html).toContain("Pending (1)");
  expect(html).toContain("Add retry test coverage");
  expect(html).toContain("Problem");
  expect(html).toContain("Proposed change");
  expect(html).toContain("Acceptance criteria");
  expect(html).toContain("Evidence");
  expect(html).toContain("Size and risk");
  expect(html).toContain(
    '<a href="https://github.com/owner/demo/blob/abc123/src/retry.ts#L12" target="_blank" rel="noreferrer"',
  );
  expect(html).toContain('href="https://github.com/owner/demo/issues/42"');
});

test("renders empty states when there are no proposals or runs", () => {
  const html = render(<ImprovePage initialView={sampleView({ proposals: [], runs: [] })} onOpenCard={() => {}} />);
  expect(html).toContain("No proposals yet.");
  expect(html).toContain("No improve runs yet.");
});

test("shows the new-run form only for operator sessions while keeping proposals readable", () => {
  const readonlyHtml = render(<ImprovePage initialView={sampleView()} onOpenCard={() => {}} />, { role: "viewer" });
  expect(readonlyHtml).toContain("Add retry test coverage");
  expect(readonlyHtml).not.toContain("<form");
  expect(readonlyHtml).not.toContain("Run improve");

  const operatorHtml = render(<ImprovePage initialView={sampleView()} onOpenCard={() => {}} />, { role: "operator" });
  expect(operatorHtml).toContain("<form");
  expect(operatorHtml).toContain("Run improve");
});

test("escapes HTML tags inside a proposal body instead of rendering raw script tags", () => {
  const html = render(
    <ImprovePage
      initialView={sampleView({
        proposals: [proposal({ body: "## Problem\n<script>alert(1)</script>" })],
      })}
      onOpenCard={() => {}}
    />,
  );
  expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  expect(html).not.toContain("<script>");
});

test("all patrol.improvePage i18n keys exist and are non-empty in English and Portuguese", () => {
  const enKeys = Object.keys(en).filter((key) => key.startsWith("patrol.improvePage.")) as (keyof typeof en)[];
  expect(enKeys.length).toBeGreaterThan(10);
  for (const key of enKeys) {
    expect(en[key].trim().length).toBeGreaterThan(0);
    expect(ptBR[key].trim().length).toBeGreaterThan(0);
  }
});
