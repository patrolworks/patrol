import { type FormEvent, useEffect, useState } from "react";
import { useSession } from "../../../session.tsx";
import { postCommand } from "../api.ts";
import { useT } from "../i18n/index.tsx";
import type { ProposalView } from "../types.ts";
import { usePendingRequest } from "./ActionBar.tsx";

export function outcomeKey(
  outcome: string | null,
): "patrol.improvePage.started" | "patrol.improvePage.discarded" | "patrol.improvePage.ignored" {
  if (outcome === "started") return "patrol.improvePage.started";
  if (outcome === "discarded") return "patrol.improvePage.discarded";
  return "patrol.improvePage.ignored";
}

export function DecideActions({
  proposal,
  initialConfirmDiscard = false,
  onDecided,
}: {
  proposal: ProposalView;
  initialConfirmDiscard?: boolean;
  onDecided(): void;
}) {
  const session = useSession();
  const { t } = useT();
  const [confirming, setConfirming] = useState(initialConfirmDiscard);
  const [reason, setReason] = useState("");
  const [requestId, setRequestId] = useState<number | null>(null);
  const [reportedId, setReportedId] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = usePendingRequest(requestId);

  useEffect(() => {
    if (requestId === null || pending?.handledAt == null || reportedId === requestId) return;
    setReportedId(requestId);
    onDecided();
  }, [requestId, pending?.handledAt, reportedId, onDecided]);

  if (session?.role !== "operator" || proposal.decision !== "pending") return null;

  const waiting = busy || (requestId !== null && pending?.handledAt == null);

  const send = async (kind: "start" | "discard", arg: string | null) => {
    setBusy(true);
    setError("");
    try {
      const id = await postCommand(proposal.card, kind, arg);
      setRequestId(id);
      setConfirming(false);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : t("patrol.errors.invalid_request"));
    } finally {
      setBusy(false);
    }
  };

  const confirmDiscard = (event: FormEvent) => {
    event.preventDefault();
    void send("discard", reason.trim() || null);
  };

  return (
    <div className="stack">
      <div className="decide-actions">
        <button type="button" className="primary" disabled={waiting} onClick={() => void send("start", null)}>
          {t("patrol.improvePage.start")}
        </button>
        {!confirming && (
          <button type="button" className="ghost" disabled={waiting} onClick={() => setConfirming(true)}>
            {t("patrol.improvePage.discard")}
          </button>
        )}
      </div>

      {confirming && (
        <form className="decide-confirm" onSubmit={confirmDiscard}>
          <input
            type="text"
            className="decide-reason-input"
            maxLength={500}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={t("patrol.improvePage.reasonPlaceholder")}
            aria-label={t("patrol.improvePage.reason")}
            disabled={waiting}
          />
          <button type="submit" className="primary" disabled={waiting}>
            {t("patrol.improvePage.confirmDiscard")}
          </button>
          <button
            type="button"
            className="ghost"
            disabled={waiting}
            onClick={() => {
              setConfirming(false);
              setReason("");
            }}
          >
            {t("patrol.improvePage.cancel")}
          </button>
        </form>
      )}

      {error && (
        <div className="callout error" role="alert">
          {error}
        </div>
      )}

      {requestId !== null && (
        <div className="panel-meta" role="status">
          {pending?.handledAt != null
            ? t(outcomeKey(pending.outcome), { outcome: pending.outcome || "ignored" })
            : t("patrol.improvePage.working")}
        </div>
      )}
    </div>
  );
}
