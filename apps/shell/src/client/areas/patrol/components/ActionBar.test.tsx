import { expect, test } from "bun:test";
import { render } from "../test-render.tsx";
import type { WorkflowsView } from "../types.ts";
import { ActionBar, actionsFor } from "./ActionBar.tsx";
import { StartWorkflowControl, startCommandArg, startCommandPayload } from "./StartWorkflowControl.tsx";

const WORKFLOWS_FIXTURE: WorkflowsView = {
  default: "default",
  workflows: [
    {
      name: "default",
      description: "Full two-candidate comparison workflow",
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
        {
          phase: "Plan",
          rubric: "plan",
          candidates: [
            {
              slot: "A",
              agent: "plan-a",
              harness: "claude",
              model: "sonnet",
              effort: "high",
              contexts: ["repo", "spec"],
            },
            {
              slot: "B",
              agent: "plan-b",
              harness: "codex",
              model: "gpt-5",
              effort: "medium",
              contexts: ["repo", "spec"],
            },
          ],
          reviewer: { agent: "reviewer", harness: "pi", model: "gemini", effort: null, contexts: [] },
          reviewerFallback: null,
        },
        {
          phase: "Build",
          rubric: "build",
          candidates: [
            {
              slot: "A",
              agent: "build-a",
              harness: "codex",
              model: "gpt-5",
              effort: "high",
              contexts: ["repo", "plan"],
            },
            {
              slot: "B",
              agent: "build-b",
              harness: "claude",
              model: "opus",
              effort: "high",
              contexts: ["repo", "plan"],
            },
          ],
          reviewer: { agent: "reviewer", harness: "pi", model: "gemini", effort: null, contexts: [] },
          reviewerFallback: null,
        },
      ],
    },
    {
      name: "fast",
      description: "Single candidate per phase",
      default: false,
      handoff: "automatic",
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
      ],
    },
  ],
};

test("actions follow the card state", () => {
  expect(actionsFor("idle").map((action) => action.kind)).toEqual(["start"]);
  expect(actionsFor("awaiting_approval").map((action) => action.kind)).toContain("approve");
  expect(actionsFor("running").map((action) => action.kind)).not.toContain("start");
  expect(actionsFor("done").map((action) => action.kind)).toContain("deploy");
});

test("the action bar lists the actions only for operator sessions", () => {
  expect(render(<ActionBar cardId="P-1" state="idle" />, { role: "viewer" })).toBe("");
  const html = render(<ActionBar cardId="P-1" state="idle" />, { role: "operator" });
  expect(html).toContain("Start");
  expect(html).not.toContain("Stop");
});

test("startCommandArg sends arg only when selected workflow differs from default", () => {
  expect(startCommandArg("", WORKFLOWS_FIXTURE)).toBeNull();
  expect(startCommandArg("default", WORKFLOWS_FIXTURE)).toBeNull();
  expect(startCommandArg("fast", WORKFLOWS_FIXTURE)).toBe("fast");
  expect(startCommandArg("fast", null)).toBe("fast");
  expect(startCommandPayload("default", WORKFLOWS_FIXTURE)).toEqual({ kind: "start", arg: null });
  expect(startCommandPayload("fast", WORKFLOWS_FIXTURE)).toEqual({ kind: "start", arg: "fast" });
});

test("StartWorkflowControl renders workflows for operator and nothing for viewer", () => {
  expect(render(<StartWorkflowControl workflows={WORKFLOWS_FIXTURE} onStart={() => {}} />, { role: "viewer" })).toBe(
    "",
  );
  const html = render(<StartWorkflowControl workflows={WORKFLOWS_FIXTURE} onStart={() => {}} />, { role: "operator" });
  expect(html).toContain("<select");
  expect(html).toContain('value="default" selected=""');
  expect(html).toContain('value="fast"');
  expect(html).toContain("Start");
});

test("ActionBar renders workflow selector on idle cards for operator only", () => {
  expect(render(<ActionBar cardId="P-1" state="idle" workflows={WORKFLOWS_FIXTURE} />, { role: "viewer" })).toBe("");
  const opHtml = render(<ActionBar cardId="P-1" state="idle" workflows={WORKFLOWS_FIXTURE} />, { role: "operator" });
  expect(opHtml).toContain("<select");
  expect(opHtml).toContain('value="default"');
  expect(opHtml).toContain('value="fast"');
});
