export type StatusTone = "ok" | "warn" | "error" | "accent" | "neutral";

/** The dictionary keys of each stage; an unknown stage stays as the API wrote it. */
const STAGE_KEYS: Record<string, string> = {
  Backlog: "patrol.stage.Backlog",
  spec: "patrol.stage.Spec",
  Spec: "patrol.stage.Spec",
  plan: "patrol.stage.Plan",
  Plan: "patrol.stage.Plan",
  build: "patrol.stage.Build",
  Build: "patrol.stage.Build",
  "spec-review": "patrol.stage.spec-review",
  "plan-review": "patrol.stage.plan-review",
  "code-review": "patrol.stage.code-review",
  "build-review": "patrol.stage.build-review",
  Ready: "patrol.stage.Ready",
  Done: "patrol.stage.Done",
};

const STATE_KEYS: Record<string, string> = {
  idle: "patrol.state.idle",
  dispatch: "patrol.state.dispatch",
  awaiting_ci: "patrol.state.awaiting_ci",
  intent: "patrol.state.intent",
  creating: "patrol.state.creating",
  provisioning: "patrol.state.provisioning",
  running: "patrol.state.running",
  collecting: "patrol.state.collecting",
  reviewing: "patrol.state.reviewing",
  accepted: "patrol.state.accepted",
  awaiting_approval: "patrol.state.awaiting_approval",
  blocked: "patrol.state.blocked",
  ready: "patrol.state.ready",
  done: "patrol.state.done",
  cancelled: "patrol.state.cancelled",
  discarded: "patrol.state.discarded",
  failed: "patrol.state.failed",
  uncertain: "patrol.state.uncertain",
  pending: "patrol.state.pending",
  open: "patrol.state.open",
  merged: "patrol.state.merged",
  success: "patrol.state.success",
  failure: "patrol.state.failure",
  ok: "patrol.state.ok",
  requested: "patrol.state.requested",
  confirm: "patrol.state.confirm",
  refused: "patrol.state.refused",
  none: "patrol.state.none",
};

export const stageKey = (stage: string): string | null => STAGE_KEYS[stage] ?? null;
export const stateKey = (state: string): string | null => STATE_KEYS[state] ?? null;

export function stateTone(state: string): StatusTone {
  switch (state) {
    case "done":
    case "accepted":
    case "merged":
    case "success":
    case "ok":
      return "ok";
    case "running":
    case "dispatch":
    case "awaiting_ci":
    case "creating":
    case "provisioning":
    case "collecting":
    case "reviewing":
    case "intent":
    case "open":
    case "requested":
      return "accent";
    case "awaiting_approval":
    case "ready":
    case "pending":
    case "confirm":
    case "uncertain":
      return "warn";
    case "blocked":
    case "failed":
    case "failure":
    case "refused":
      return "error";
    default:
      return "neutral";
  }
}
