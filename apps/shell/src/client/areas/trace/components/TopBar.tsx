import type { FacetsResponse, HealthResponse, ScopeInfo } from "../api/types";
import { useT } from "../i18n/index";

export type WindowPreset = "24h" | "7d" | "30d" | "90d";

export type GlobalFilters = {
  scopes: string[];
  window: WindowPreset;
  harness: string;
  model: string;
  stage: string;
};

export function TopBar(props: {
  allScopes: readonly ScopeInfo[];
  facets: FacetsResponse | null;
  filters: GlobalFilters;
  health: HealthResponse | null;
  loading: boolean;
  onChange: (next: GlobalFilters) => void;
  onRefresh: () => void;
}) {
  const { t } = useT();
  const toggleScope = (slug: string) => {
    const active = props.filters.scopes.includes(slug);
    if (active && props.filters.scopes.length === 1) return;
    const next = active ? props.filters.scopes.filter((s) => s !== slug) : [...props.filters.scopes, slug];
    props.onChange({ ...props.filters, scopes: next });
  };

  const chosen = props.filters.scopes.length;
  const all = props.allScopes.length;
  const label =
    chosen === all ? t("trace.topbar.allScopes", { count: all }) : t("trace.topbar.someScopes", { chosen, count: all });
  return (
    <div className="topbar">
      <details className="menu">
        <summary className="btn">
          {t("trace.topbar.scopes")} {label} <span aria-hidden="true">▾</span>
        </summary>
        <div className="menu-body">
          {props.allScopes.map((s) => {
            const on = props.filters.scopes.includes(s.slug);
            return (
              <label className="menu-item" key={s.slug} title={s.slug}>
                <input type="checkbox" checked={on} onChange={() => toggleScope(s.slug)} />
                <span>{s.name}</span>
              </label>
            );
          })}
        </div>
      </details>

      <div className="topbar-controls">
        <label className="stat-label">
          {t("trace.topbar.window")}{" "}
          <select
            className="select"
            value={props.filters.window}
            onChange={(e) =>
              props.onChange({
                ...props.filters,
                window: e.target.value as WindowPreset,
              })
            }
          >
            <option value="24h">{t("trace.topbar.last24h")}</option>
            <option value="7d">{t("trace.topbar.last7d")}</option>
            <option value="30d">{t("trace.topbar.last30d")}</option>
            <option value="90d">{t("trace.topbar.last90d")}</option>
          </select>
        </label>

        <label className="stat-label">
          {t("trace.topbar.harness")}{" "}
          <select
            className="select"
            value={props.filters.harness}
            onChange={(e) => props.onChange({ ...props.filters, harness: e.target.value })}
          >
            <option value="">{t("trace.topbar.all")}</option>
            {(props.facets?.harnesses ?? []).map((h) => (
              <option key={h} value={h}>
                {h}
              </option>
            ))}
          </select>
        </label>

        <details className="menu">
          <summary className="btn">
            {t("trace.topbar.more")} <span aria-hidden="true">▾</span>
          </summary>
          <div className="menu-body">
            <label className="stat-label">
              {t("trace.topbar.model")}{" "}
              <select
                className="select"
                value={props.filters.model}
                onChange={(e) => props.onChange({ ...props.filters, model: e.target.value })}
              >
                <option value="">{t("trace.topbar.allF")}</option>
                {(props.facets?.models ?? []).map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </label>

            <label className="stat-label">
              {t("trace.topbar.stage")}{" "}
              <select
                className="select"
                value={props.filters.stage}
                onChange={(e) => props.onChange({ ...props.filters, stage: e.target.value })}
              >
                <option value="">{t("trace.topbar.allStages")}</option>
                {(props.facets?.stages ?? []).map((st) => (
                  <option key={st} value={st}>
                    {st}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </details>

        {props.health && (
          <span className={`badge ${props.health.status === "ok" ? "badge-ok" : "badge-warn"}`}>
            {props.health.status === "ok" ? t("trace.topbar.healthy") : t("trace.topbar.degraded")}
          </span>
        )}
      </div>
    </div>
  );
}
