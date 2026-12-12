import { useEffect, useState } from "react";
import { useSession } from "../../../session.tsx";
import { useT } from "../i18n/index.tsx";
import type { CardSummary, WorkflowsView } from "../types.ts";

/** Returns `null` when the chosen workflow is the default, or the workflow name otherwise. */
export function startCommandArg(selected: string, workflows: WorkflowsView | null | undefined): string | null {
  const trimmed = selected.trim();
  if (!trimmed) return null;
  if (workflows && trimmed === workflows.default) return null;
  return trimmed;
}

/** Command payload posted to `/commands` when starting a card. */
export function startCommandPayload(
  selected: string,
  workflows: WorkflowsView | null | undefined,
): { kind: "start"; arg: string | null } {
  return { kind: "start", arg: startCommandArg(selected, workflows) };
}

/** Whether a card on the board can currently be started by an operator. */
export function canStartCard(card: Pick<CardSummary, "stage" | "state">): boolean {
  return card.stage === "Backlog" && (card.state === "idle" || card.state === "cancelled");
}

/** Operator-only workflow selector + Start button. */
export function StartWorkflowControl({
  workflows,
  labelKey = "patrol.action.start",
  disabled = false,
  onStart,
}: {
  workflows?: WorkflowsView | null;
  labelKey?: "patrol.action.start";
  /** Set while a start for this card is in flight, so it cannot be sent twice. */
  disabled?: boolean;
  onStart(arg: string | null): void | Promise<void>;
}) {
  const session = useSession();
  const { t } = useT();
  const list = workflows?.workflows ?? [];
  const defaultName = workflows?.default ?? list[0]?.name ?? "";
  const [selected, setSelected] = useState(defaultName);

  useEffect(() => {
    setSelected((prev) => {
      if (prev && list.some((item) => item.name === prev)) return prev;
      return defaultName;
    });
  }, [defaultName, list]);

  if (session?.role !== "operator") return null;

  const activeSelection = selected && list.some((item) => item.name === selected) ? selected : defaultName;

  return (
    <span className="start-workflow-control">
      {list.length > 0 && (
        <select
          aria-label={t("patrol.workflow.selectLabel")}
          value={activeSelection}
          onChange={(event) => setSelected(event.target.value)}
          disabled={disabled}
        >
          {list.map((wf) => (
            <option key={wf.name} value={wf.name}>
              {wf.name === workflows?.default ? t("patrol.workflow.defaultOption", { name: wf.name }) : wf.name}
            </option>
          ))}
        </select>
      )}
      <button
        type="button"
        disabled={disabled}
        onClick={() => void onStart(startCommandArg(activeSelection, workflows))}
      >
        {t(labelKey)}
      </button>
    </span>
  );
}
