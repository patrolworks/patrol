import { useState } from "react";
import type { FacetsResponse } from "../api/types";
import type { GlobalFilters } from "../components/TopBar";
import { useT } from "../i18n/index";
import { ArenaPage } from "./ArenaPage";
import { ExperimentsPage } from "./ExperimentsPage";

export type CompareMode = "agents" | "ab";

/**
 * One page for comparing: by agent, which is the arena, or an A/B test, which is what the experiments were. The route
 * of each mode no longer exists on its own: this page is where both live.
 */
export function ComparePage(props: {
  filters: GlobalFilters;
  facets: FacetsResponse | null;
  refreshTick: number;
  onUnauthorized: () => void;
  onLoadingChange: (loading: boolean) => void;
  onOpenSessions: (filter: Record<string, string>) => void;
}) {
  const { t } = useT();
  const [mode, setMode] = useState<CompareMode>("agents");
  const modes: [CompareMode, string][] = [
    ["agents", t("trace.compare.byAgent")],
    ["ab", t("trace.compare.ab")],
  ];
  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("trace.compare.title")}</h1>
        </div>
        <div className="segmented" role="tablist" aria-label={t("trace.compare.title")}>
          {modes.map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={mode === id}
              className={`btn${mode === id ? " btn-active" : ""}`}
              onClick={() => setMode(id)}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      {mode === "agents" ? (
        <ArenaPage
          filters={props.filters}
          refreshTick={props.refreshTick}
          onUnauthorized={props.onUnauthorized}
          onLoadingChange={props.onLoadingChange}
          onOpenSessions={props.onOpenSessions}
        />
      ) : (
        <ExperimentsPage
          filters={props.filters}
          facets={props.facets}
          refreshTick={props.refreshTick}
          onUnauthorized={props.onUnauthorized}
          onLoadingChange={props.onLoadingChange}
        />
      )}
    </>
  );
}
