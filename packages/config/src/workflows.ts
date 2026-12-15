/** Strict workflow validation and normalization into the pure kernel model. */

import { type ContextKind, PHASES, type Phase, SLOTS } from "../../contracts/src/index.ts";
import type {
  AgentSpec,
  CandidateSpec,
  Effort,
  StageSpec,
  WorkflowSpec,
} from "../../kernel/src/foundation/model.ts";
import { fail, type ParseContext } from "./errors.ts";
import {
  arrayValue,
  asMapping,
  closed,
  enumValue,
  indexPath,
  integerValue,
  optionalBoolean,
  optionalEnum,
  optionalInteger,
  optionalText,
  requiredKey,
  textValue,
} from "./validate.ts";

export const NAME_PATTERN = /^[a-z][a-z0-9-]{0,30}$/;
export const WORKFLOW_NAME = NAME_PATTERN;
export const HARNESSES = [
  "claude",
  "codex",
  "opencode",
  "pi",
  "agy",
  "grok",
  "fake",
  "http",
] as const;
export type Harness = (typeof HARNESSES)[number];
export const EFFORTS = ["low", "medium", "high", "xhigh", "max"] as const;
export const CONTEXT_KINDS = [
  "memory",
  "codebase",
  "repo",
  "impact",
] as const satisfies readonly ContextKind[];
export const AGENT_REF = /^[a-z][a-z0-9-]{0,62}:[a-z][a-z0-9-]{0,62}$/;
export const REPO_NAME = /^[A-Za-z0-9][A-Za-z0-9-]*\/[A-Za-z0-9._-]+$/;

export const WORKFLOW_KEYS = [
  "default",
  "description",
  "handoff",
  "max_review_attempts",
  "max_infra_retries",
  "enabled_through",
  "stages",
] as const;
export const STAGE_KEYS = ["candidates", "reviewer", "reviewer_fallback", "rubric"] as const;
export const AGENT_KEYS = ["agent", "harness", "model", "effort", "contexts"] as const;

export function parseWorkflows(
  rawValue: unknown,
  file: string,
): { workflows: Record<string, WorkflowSpec>; defaultWorkflow: string } {
  const rootCtx: ParseContext = { file };
  const root = asMapping(rawValue, "workflows", rootCtx);
  const names = Object.keys(root);
  if (names.length === 0) fail(rootCtx, "workflows", "must declare at least one workflow");
  for (const name of [...names].sort()) {
    if (!WORKFLOW_NAME.test(name)) {
      fail(rootCtx, `workflows.${name}`, "workflow name must match ^[a-z][a-z0-9-]{0,30}$");
    }
  }

  const workflows: Record<string, WorkflowSpec> = {};
  for (const name of [...names].sort()) {
    const ctx: ParseContext = { file, workflow: name };
    workflows[name] = parseWorkflow(name, root[name], ctx);
  }
  const defaults = Object.values(workflows).filter((workflow) => workflow.default);
  if (defaults.length !== 1) {
    fail(
      rootCtx,
      "workflows",
      `exactly one workflow must set default: true (found ${defaults.length}; workflows: ${names.join(", ")})`,
    );
  }
  const defaultWorkflow = defaults[0]?.name;
  if (defaultWorkflow === undefined)
    fail(rootCtx, "workflows", "exactly one workflow must set default: true");
  return { workflows, defaultWorkflow };
}

function parseWorkflow(name: string, raw: unknown, ctx: ParseContext): WorkflowSpec {
  const path = `workflows.${name}`;
  const obj = asMapping(raw, path, ctx);
  closed(obj, WORKFLOW_KEYS, path, ctx);
  const isDefault = optionalBoolean(obj.default, `${path}.default`, ctx) ?? false;
  const description = optionalText(obj.description, `${path}.description`, ctx) ?? "";
  const handoff =
    optionalEnum(obj.handoff, ["automatic", "manual"] as const, `${path}.handoff`, ctx) ??
    "automatic";
  const maxReviewAttempts =
    optionalInteger(obj.max_review_attempts, `${path}.max_review_attempts`, ctx, { min: 1 }) ?? 3;
  const maxInfraRetries =
    optionalInteger(obj.max_infra_retries, `${path}.max_infra_retries`, ctx, { min: 0 }) ?? 2;
  const enabledThrough =
    optionalEnum(obj.enabled_through, PHASES, `${path}.enabled_through`, ctx) ?? "Build";
  const stages = parseStages(requiredKey(obj, "stages", path, ctx), `${path}.stages`, ctx);
  return {
    name,
    default: isDefault,
    description,
    handoff,
    maxReviewAttempts,
    maxInfraRetries,
    enabledThrough,
    stages,
  };
}

function parseStages(raw: unknown, path: string, ctx: ParseContext): Record<Phase, StageSpec> {
  const obj = asMapping(raw, path, ctx);
  closed(obj, PHASES, path, ctx);
  const stages = {} as Record<Phase, StageSpec>;
  for (const phase of PHASES) {
    const stageRaw = requiredKey(obj, phase, path, ctx);
    stages[phase] = parseStage(phase, stageRaw, `${path}.${phase}`, ctx);
  }
  return stages;
}

function parseStage(phase: Phase, raw: unknown, path: string, ctx: ParseContext): StageSpec {
  const obj = asMapping(raw, path, ctx);
  closed(obj, STAGE_KEYS, path, ctx);
  const candidatesRaw = requiredKey(obj, "candidates", path, ctx);
  const candidateItems = arrayValue(candidatesRaw, `${path}.candidates`, ctx, {
    min: 1,
    max: SLOTS.length,
  });
  const candidates: CandidateSpec[] = candidateItems.map((item, index) => {
    const candidatePath = indexPath(`${path}.candidates`, index);
    const agent = parseAgent(item, candidatePath, ctx);
    if (agent.contexts.includes("impact")) {
      fail(
        ctx,
        `${candidatePath}.contexts`,
        "impact context is only allowed for the Build reviewer",
      );
    }
    const slot = SLOTS[index];
    if (slot === undefined) fail(ctx, `${candidatePath}`, "too many candidates");
    return { ...agent, slot };
  });

  const reviewer = parseAgent(requiredKey(obj, "reviewer", path, ctx), `${path}.reviewer`, ctx);
  const fallbackRaw = obj.reviewer_fallback;
  const reviewerFallback =
    fallbackRaw === undefined || fallbackRaw === null
      ? null
      : parseAgent(fallbackRaw, `${path}.reviewer_fallback`, ctx);
  const rubric = textValue(requiredKey(obj, "rubric", path, ctx), `${path}.rubric`, ctx);

  validateReviewerContexts(reviewer, phase, `${path}.reviewer`, ctx);
  if (reviewerFallback !== null) {
    validateReviewerContexts(reviewerFallback, phase, `${path}.reviewer_fallback`, ctx);
  }

  const candidateHarnesses = new Set(candidates.map((candidate) => candidate.harness));
  if (candidateHarnesses.has(reviewer.harness)) {
    fail(
      ctx,
      `${path}.reviewer.harness`,
      `harness ${reviewer.harness} also produces a candidate; reviewer must differ from every candidate`,
    );
  }
  if (reviewerFallback !== null) {
    if (reviewerFallback.harness === reviewer.harness) {
      fail(
        ctx,
        `${path}.reviewer_fallback.harness`,
        `must differ from the reviewer harness (${reviewer.harness})`,
      );
    }
    if (candidateHarnesses.has(reviewerFallback.harness)) {
      fail(
        ctx,
        `${path}.reviewer_fallback.harness`,
        `harness ${reviewerFallback.harness} also produces a candidate; fallback reviewer must differ from every candidate`,
      );
    }
  }

  return { phase, candidates, reviewer, reviewerFallback, rubric };
}

function validateReviewerContexts(
  agent: AgentSpec,
  phase: Phase,
  path: string,
  ctx: ParseContext,
): void {
  if (agent.contexts.includes("memory")) {
    fail(ctx, `${path}.contexts`, "reviewers never receive memory context");
  }
  if (agent.contexts.includes("impact") && phase !== "Build") {
    fail(ctx, `${path}.contexts`, "impact context is only allowed for the Build reviewer");
  }
}

function parseAgent(raw: unknown, path: string, ctx: ParseContext): AgentSpec {
  const obj = asMapping(raw, path, ctx);
  closed(obj, AGENT_KEYS, path, ctx);
  const agent = textValue(requiredKey(obj, "agent", path, ctx), `${path}.agent`, ctx);
  if (!AGENT_REF.test(agent)) {
    fail(ctx, `${path}.agent`, "must be <plugin>:<persona> with lowercase names");
  }
  const harness = enumValue(
    requiredKey(obj, "harness", path, ctx),
    HARNESSES,
    `${path}.harness`,
    ctx,
  );
  const model = textValue(requiredKey(obj, "model", path, ctx), `${path}.model`, ctx);
  let effort: Effort | null = null;
  if (obj.effort !== undefined && obj.effort !== null) {
    effort = enumValue(obj.effort, EFFORTS, `${path}.effort`, ctx);
  }
  let contexts: ContextKind[] = [];
  if (obj.contexts !== undefined) {
    contexts = parseContexts(obj.contexts, `${path}.contexts`, ctx);
  }
  return { agent, harness, model, effort, contexts };
}

function parseContexts(raw: unknown, path: string, ctx: ParseContext): ContextKind[] {
  const items = arrayValue(raw, path, ctx);
  const out: ContextKind[] = [];
  items.forEach((item, index) => {
    const kind = enumValue(item, CONTEXT_KINDS, indexPath(path, index), ctx) as ContextKind;
    if (out.includes(kind)) fail(ctx, indexPath(path, index), `repeated context ${kind}`);
    out.push(kind);
  });
  return out;
}

export function parseWorkflowLimits(rawValue: unknown, file: string): Record<string, number> {
  const ctx: ParseContext = { file };
  const obj = asMapping(rawValue, "workflow_limits", ctx);
  const limits: Record<string, number> = {};
  for (const harness of [...Object.keys(obj)].sort()) {
    const path = `workflow_limits.${harness}`;
    if (!(HARNESSES as readonly string[]).includes(harness)) {
      fail(ctx, path, `unknown harness; expected one of ${HARNESSES.join(", ")}`);
    }
    limits[harness] = integerValue(obj[harness], path, ctx, { min: 1 });
  }
  return limits;
}
