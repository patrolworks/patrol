import { expect, test } from "bun:test";
import { render } from "../test-render.tsx";
import type { WorkflowsView } from "../types.ts";
import { WorkflowsPage } from "./WorkflowsPage.tsx";

const FIXTURE: WorkflowsView = {
  default: "default",
  workflows: [
    {
      name: "default",
      description: "Full comparison workflow",
      default: true,
      handoff: "automatic",
      maxReviewAttempts: 2,
      enabledThrough: "Build",
      stages: [
        {
          phase: "Spec",
          rubric: "spec",
          candidates: [
            { slot: "A", agent: "spec-a", harness: "claude", model: "sonnet", effort: "high", contexts: ["repo"] },
            { slot: "B", agent: "spec-b", harness: "codex", model: "gpt-5", effort: "medium", contexts: ["repo"] },
          ],
          reviewer: { agent: "reviewer", harness: "pi", model: "gemini", effort: null, contexts: [] },
          reviewerFallback: { agent: "reviewer-fb", harness: "claude", model: "opus", effort: null, contexts: [] },
        },
      ],
    },
    {
      name: "fast",
      description: "Single candidate fast path",
      default: false,
      handoff: "manual",
      maxReviewAttempts: 1,
      enabledThrough: "Build",
      stages: [
        {
          phase: "Spec",
          rubric: "spec",
          candidates: [
            { slot: "A", agent: "spec-fast", harness: "claude", model: "sonnet", effort: null, contexts: ["repo"] },
          ],
          reviewer: { agent: "reviewer", harness: "codex", model: "gpt-5", effort: null, contexts: [] },
          reviewerFallback: null,
        },
        {
          phase: "Plan",
          rubric: "plan",
          candidates: [
            {
              slot: "A",
              agent: "plan-fast",
              harness: "claude",
              model: "sonnet",
              effort: null,
              contexts: ["repo", "spec"],
            },
          ],
          reviewer: { agent: "reviewer", harness: "codex", model: "gpt-5", effort: null, contexts: [] },
          reviewerFallback: null,
        },
        {
          phase: "Build",
          rubric: "build",
          candidates: [
            {
              slot: "A",
              agent: "build-fast",
              harness: "claude",
              model: "opus",
              effort: null,
              contexts: ["repo", "plan"],
            },
          ],
          reviewer: { agent: "reviewer", harness: "codex", model: "gpt-5", effort: null, contexts: [] },
          reviewerFallback: null,
        },
      ],
    },
  ],
};

test("WorkflowsPage renders both workflows, marks default, and draws only idle nodes", () => {
  const html = render(<WorkflowsPage data={FIXTURE} loading={false} error="" onSelectWorkflow={() => {}} />, {
    role: "viewer",
  });
  expect(html).toContain("default");
  expect(html).toContain("fast");
  expect(html).toContain("Default");
  expect(html).toContain("Full comparison workflow");
  expect(html).toContain("claude/sonnet (high)");
  expect(html).toContain("graph-edge dashed");
  expect(html).not.toContain("graph-node interactive winner");
  expect(html).not.toContain("graph-node interactive active");
  expect(html).not.toContain(">Start</button>");
  expect(html).not.toContain(">Approve</button>");
});

test("WorkflowsPage renders selected fast workflow with 1 candidate per phase and distinct reviewer harness", () => {
  const html = render(
    <WorkflowsPage data={FIXTURE} selectedName="fast" loading={false} error="" onSelectWorkflow={() => {}} />,
    { role: "operator" },
  );
  expect(html).toContain("Single candidate fast path");
  expect(html).toContain("claude/sonnet");
  expect(html).toContain("codex/gpt-5");
  expect(html).not.toContain("Spec · B");
  expect(html).not.toContain("graph-node interactive winner");
  expect(html).not.toContain("graph-node interactive active");
});
