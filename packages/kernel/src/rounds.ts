/** One round is the candidates of one stage attempt. Pure: what to dispatch, and whether the round is over. */

import type { Stage } from "../../contracts/src/index.ts";
import type { Outcome } from "./workflow.ts";

export { type Pending, planDispatch } from "./foundation/scheduler.ts";

export const QUOTA_PREFIX = "quota: ";
export const MAX_QUOTA_FAILURES = 24;

export type ExecState =
  | "intent"
  | "creating"
  | "provisioning"
  | "running"
  | "collecting"
  | "accepted"
  | "failed"
  | "cancelled"
  | "uncertain";

export const TERMINAL: ReadonlySet<ExecState> = new Set<ExecState>([
  "accepted",
  "failed",
  "cancelled",
]);

/** The fields a round reads; the store row is wider and stays outside the kernel. */
export type RoundExecution = {
  slot: string;
  infra_retry: number;
  state: ExecState;
  reason: string;
  result_status: string | null;
};

export type Want = { stage: Stage; slot: string; infra_retry: number };
export type SlotResult = {
  slot: string;
  status: string;
  execution: RoundExecution | null;
  reason: string;
};
export type RoundView = {
  dispatch: Want[];
  running: string[];
  waiting: string[];
  results: SlotResult[];
  done: boolean;
};

export type BuildExecution = RoundExecution & { candidate_sha: string | null };
export type BuildQuotaHold = {
  slot: string;
  infra_retry: number;
  harness: string;
  reason: string;
  until: number;
};

export function isBuildDelivery<T extends BuildExecution>(
  execution: T,
): execution is T & { candidate_sha: string } {
  return (
    execution.state === "accepted" &&
    execution.result_status === "succeeded" &&
    execution.candidate_sha !== null
  );
}

export function buildQuotaView(
  base: RoundView,
  executions: readonly BuildExecution[],
  holds: readonly BuildQuotaHold[],
  closures: readonly BuildQuotaHold[],
) {
  const dispatch: Want[] = [];
  const waiting = [...base.waiting];
  const results = [...base.results];
  const quotaWaits: BuildQuotaHold[] = [];
  const proposedClosures: BuildQuotaHold[] = [];
  const deliveries = executions.filter(isBuildDelivery);
  for (const want of base.dispatch) {
    const matches = (hold: BuildQuotaHold) =>
      hold.slot === want.slot && hold.infra_retry === want.infra_retry;
    const closed = closures.find(matches);
    const held = holds.find(matches);
    if (closed) {
      const previous = executions.find(
        (execution) =>
          execution.slot === want.slot && execution.infra_retry === want.infra_retry - 1,
      );
      results.push({
        slot: want.slot,
        status: "skipped_quota",
        execution: previous ?? null,
        reason: closed.reason,
      });
    } else if (held) {
      waiting.push(want.slot);
      quotaWaits.push(held);
      if (deliveries.some((execution) => execution.slot !== want.slot)) proposedClosures.push(held);
    } else {
      dispatch.push(want);
    }
  }
  return {
    dispatch,
    running: base.running,
    waiting,
    results,
    quotaWaits,
    proposedClosures,
    done: dispatch.length === 0 && base.running.length === 0 && waiting.length === 0,
  };
}

export function isQuota(execution: RoundExecution): boolean {
  return execution.state === "failed" && execution.reason.startsWith(QUOTA_PREFIX);
}

export function view(
  stage: Stage,
  slots: readonly string[],
  executions: readonly RoundExecution[],
  maxInfraRetries: number,
  waiting: ReadonlySet<string> = new Set(),
): RoundView {
  const dispatch: Want[] = [];
  const running: string[] = [];
  const held: string[] = [];
  const results: SlotResult[] = [];
  for (const slot of slots) {
    const mine = executions.filter((execution) => execution.slot === slot);
    const last = mine.reduce<RoundExecution | null>(
      (best, execution) =>
        best === null || execution.infra_retry > best.infra_retry ? execution : best,
      null,
    );
    if (last === null) {
      if (waiting.has(slot)) held.push(slot);
      else dispatch.push({ stage, slot, infra_retry: 0 });
    } else if (!TERMINAL.has(last.state)) running.push(slot);
    else if (last.state === "accepted") {
      results.push({
        slot,
        status: last.result_status || "succeeded",
        execution: last,
        reason: last.reason,
      });
    } else if (canRetry(last, mine, maxInfraRetries)) {
      dispatch.push({ stage, slot, infra_retry: last.infra_retry + 1 });
    } else {
      results.push({ slot, status: "failed", execution: last, reason: last.reason || last.state });
    }
  }
  return {
    dispatch,
    running,
    waiting: held,
    results,
    done: dispatch.length === 0 && running.length === 0 && held.length === 0,
  };
}

export function producerOutcome(results: readonly SlotResult[]): Outcome {
  if (results.some((result) => result.status === "succeeded")) return { kind: "ProducerSucceeded" };
  const blocked = results.filter((result) => result.status === "blocked");
  if (blocked.length > 0) {
    return {
      kind: "StepBlocked",
      reason: blocked.map((result) => `candidate ${result.slot}: ${result.reason}`).join("; "),
    };
  }
  return {
    kind: "StepBlocked",
    reason: `all candidates failed: ${results.map((result) => `${result.slot}: ${result.reason}`).join("; ")}`,
  };
}

export function reviewSlots(producerResults: readonly SlotResult[]): string[] {
  return producerResults
    .filter((result) => result.status === "succeeded")
    .map((result) => result.slot);
}

function canRetry(
  last: RoundExecution,
  mine: readonly RoundExecution[],
  maxInfraRetries: number,
): boolean {
  if (isQuota(last)) return mine.filter(isQuota).length < MAX_QUOTA_FAILURES;
  const spent = mine.filter(
    (execution) => execution.state === "failed" && !isQuota(execution),
  ).length;
  return last.state === "failed" && spent <= maxInfraRetries;
}
