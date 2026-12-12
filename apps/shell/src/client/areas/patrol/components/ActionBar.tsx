import { useEffect, useState } from "react";
import { useSession } from "../../../session.tsx";
import { fetchRequest, postCommand, type RequestResult } from "../api.ts";
import { type Key, useT } from "../i18n/index.tsx";
import type { WorkflowsView } from "../types.ts";
import { StartWorkflowControl } from "./StartWorkflowControl.tsx";

type Action = { kind: string; key: Key; needs?: "text" | "glob" | "stage"; states?: readonly string[] };

const ALL = [
  "idle",
  "dispatch",
  "running",
  "reviewing",
  "awaiting_ci",
  "awaiting_approval",
  "uncertain",
  "ready",
  "blocked",
  "failed",
  "cancelled",
] as const;
const WORKING = ALL.filter((state) => state !== "idle" && state !== "cancelled");

/** Which actions fit which state. The bridge decides again when it applies the request. */
export const ACTIONS: readonly Action[] = [
  { kind: "start", key: "patrol.action.start", states: ["idle", "cancelled"] },
  { kind: "approve", key: "patrol.action.approve", states: ["awaiting_approval"] },
  { kind: "revise", key: "patrol.action.revise", needs: "text", states: WORKING },
  { kind: "restart", key: "patrol.action.restart", needs: "stage", states: WORKING },
  { kind: "allow-path", key: "patrol.action.allowPath", needs: "glob", states: WORKING },
  { kind: "review", key: "patrol.action.review", states: ["ready", "done"] },
  { kind: "fix", key: "patrol.action.fix", states: ["ready", "blocked", "done"] },
  { kind: "stop", key: "patrol.action.stop", states: WORKING },
  { kind: "deploy", key: "patrol.action.deploy", states: ["done"] },
];

export function actionsFor(state: string): Action[] {
  return ACTIONS.filter((action) => !action.states || action.states.includes(state));
}

/** The bridge records a refusal or a no-op as an outcome starting with `refused` or `ignored`. */
export function requestFailed(outcome: string | null): boolean {
  return outcome !== null && /^(refused|ignored)/.test(outcome);
}

/** The pending request, then its outcome, once the bridge has applied it. */
export function usePendingRequest(id: number | null): RequestResult | null {
  const [result, setResult] = useState<RequestResult | null>(null);
  useEffect(() => {
    setResult(null);
    if (id === null) return;
    let stopped = false;
    const poll = async () => {
      try {
        const next = await fetchRequest(id);
        if (stopped) return;
        setResult(next);
        if (next.handledAt === null) setTimeout(poll, 2000);
      } catch {
        if (!stopped) setTimeout(poll, 5000);
      }
    };
    void poll();
    return () => {
      stopped = true;
    };
  }, [id]);
  return result;
}

export function ActionBar({
  cardId,
  state,
  workflows,
}: {
  cardId: string;
  state: string;
  workflows?: WorkflowsView | null;
}) {
  const session = useSession();
  const { t } = useT();
  const [pending, setPending] = useState<Action | null>(null);
  const [value, setValue] = useState("");
  const [requestId, setRequestId] = useState<number | null>(null);
  const [error, setError] = useState("");
  const result = usePendingRequest(requestId);

  if (session?.role !== "operator") return null;

  async function send(action: Action, arg: string | null) {
    setError("");
    try {
      setRequestId(await postCommand(cardId, action.kind, arg));
      setPending(null);
      setValue("");
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    }
  }

  return (
    <section className="panel action-bar" aria-label={t("patrol.actions.label")}>
      <div className="action-buttons">
        {actionsFor(state).map((action) =>
          action.kind === "start" ? (
            <StartWorkflowControl
              key={action.kind}
              workflows={workflows ?? null}
              onStart={(arg) => send(action, arg)}
            />
          ) : (
            <button
              key={action.kind}
              type="button"
              onClick={() => (action.needs ? setPending(action) : void send(action, null))}
            >
              {t(action.key)}
            </button>
          ),
        )}
      </div>
      {pending && (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void send(pending, value.trim() || null);
          }}
        >
          {pending.needs === "stage" ? (
            <select value={value} onChange={(event) => setValue(event.target.value)}>
              <option value="">{t("patrol.actions.stage")}</option>
              {["spec", "plan", "build"].map((stage) => (
                <option key={stage} value={stage}>
                  {stage}
                </option>
              ))}
            </select>
          ) : pending.needs === "text" ? (
            <textarea value={value} onChange={(event) => setValue(event.target.value)} rows={4} maxLength={16384} />
          ) : (
            <input
              value={value}
              onChange={(event) => setValue(event.target.value)}
              placeholder={t("patrol.actions.pathPlaceholder")}
            />
          )}
          <button type="submit">{t(pending.key)}</button>
          <button type="button" onClick={() => setPending(null)}>
            {t("patrol.actions.cancel")}
          </button>
        </form>
      )}
      {error && <p role="alert">{error}</p>}
      {requestId !== null && (
        <p className="panel-meta" role="status">
          {t("patrol.actions.request", {
            id: requestId,
            state: result?.handledAt ? (result.outcome ?? t("patrol.actions.applied")) : t("patrol.actions.waiting"),
          })}
        </p>
      )}
    </section>
  );
}

export type StartPhase = "starting" | "started" | "failed";

/** Inline board-row start selector, restricted to operator sessions. */
export function BoardStartAction({
  cardId,
  workflows,
  onStatus,
  onHandled,
}: {
  cardId: string;
  workflows?: WorkflowsView | null;
  /** Reports each phase to the board, which outlives this row once the card leaves the Backlog. */
  onStatus?(cardId: string, phase: StartPhase, detail: string | null): void;
  /** Called once when the start request has been handled, so the board can reload. */
  onHandled?(): void;
}) {
  const session = useSession();
  const { t } = useT();
  const [requestId, setRequestId] = useState<number | null>(null);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const result = usePendingRequest(requestId);
  const handled = result?.handledAt != null;
  const waiting = sending || (requestId !== null && !handled);

  // Runs once when the request is handled; the callbacks are fresh closures on every render.
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs once when the request is handled, not on each new callback
  useEffect(() => {
    if (!handled) return;
    const outcome = result?.outcome ?? null;
    onStatus?.(cardId, requestFailed(outcome) ? "failed" : "started", outcome);
    onHandled?.();
  }, [handled]);

  if (session?.role !== "operator") return null;

  async function handleStart(arg: string | null) {
    if (waiting) return;
    setError("");
    setSending(true);
    try {
      const id = await postCommand(cardId, "start", arg);
      setRequestId(id);
      onStatus?.(cardId, "starting", null);
    } catch (exc) {
      const detail = exc instanceof Error ? exc.message : String(exc);
      setError(detail);
      onStatus?.(cardId, "failed", detail);
    } finally {
      setSending(false);
    }
  }

  return (
    <div className="board-start-action">
      <StartWorkflowControl workflows={workflows ?? null} onStart={handleStart} disabled={waiting} />
      {waiting && (
        <span className="badge accent" role="status" title={requestId === null ? undefined : `#${requestId}`}>
          {t("patrol.board.starting")}
        </span>
      )}
      {error && !waiting && (
        <div className="callout error" role="alert">
          {t("patrol.board.startFailed")} <span className="cell-sub">{error}</span>
        </div>
      )}
    </div>
  );
}
