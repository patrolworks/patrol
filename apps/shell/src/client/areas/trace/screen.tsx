import { useCallback, useEffect, useState } from "react";

/** Whether the screen is narrow enough that the filters must stay behind a button. */
const NARROW = "(max-width: 760px)";
function useNarrow(): boolean {
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const query = window.matchMedia(NARROW);
    const update = () => setNarrow(query.matches);
    update();
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  return narrow;
}

import { createPortal } from "react-dom";
import { useAreaControls } from "../../app.tsx";

import type { RouteProps } from "../types.ts";
import { windowBounds } from "./api/filters.ts";
import { fetchFacets, fetchScopes } from "./api/queries.ts";
import type { FacetsResponse, ScopeInfo } from "./api/types.ts";
import { type GlobalFilters, TopBar } from "./components/TopBar.tsx";
import { I18nProvider, useT } from "./i18n/index.tsx";
import { ComparePage } from "./pages/ComparePage.tsx";
import { MemoriesPage } from "./pages/MemoriesPage.tsx";
import { OverviewPage } from "./pages/OverviewPage.tsx";
import { SessionDetailPage } from "./pages/SessionDetailPage.tsx";
import { SessionsPage } from "./pages/SessionsPage.tsx";
import { ToolsPage } from "./pages/ToolsPage.tsx";
import "./styles/web.css";

function navigate(path: string) {
  window.history.pushState(null, "", path);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

let savedFilters: GlobalFilters = { scopes: [], window: "7d", harness: "", model: "", stage: "" };
let drillFilter: Record<string, string> = {};

function TraceScreen({ params }: RouteProps) {
  const { t } = useT();
  const [scopes, setScopes] = useState<ScopeInfo[]>([]);
  const [facets, setFacets] = useState<FacetsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);
  const [extra, setExtra] = useState<Record<string, string>>(() => drillFilter);
  const [filters, setFilters] = useState<GlobalFilters>(() => savedFilters);
  useEffect(() => {
    savedFilters = filters;
  }, [filters]);
  const onUnauthorized = useCallback(() => {}, []);
  useEffect(() => {
    const controller = new AbortController();
    fetchScopes(controller.signal)
      .then((result) => {
        setScopes(result.scopes);
        setFilters((previous) => ({
          ...previous,
          scopes: previous.scopes.length ? previous.scopes : result.scopes.map((scope) => scope.slug),
        }));
      })
      .catch(() => {});
    return () => controller.abort();
  }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: facets are refetched when the filters change, not when a scope list arrives
  useEffect(() => {
    if (!filters.scopes.length) return;
    const controller = new AbortController();
    const bounds = windowBounds(filters.window);
    fetchFacets({ scopes: filters.scopes, since: bounds.since, until: bounds.until }, controller.signal)
      .then(setFacets)
      .catch(() => {});
    return () => controller.abort();
  }, [filters.scopes, filters.window, refreshTick]);
  const common = { refreshTick, onUnauthorized, onLoadingChange: setLoading };
  const path = window.location.pathname;
  // The filters of the area live in the second band of the shell, beside the tabs, and not in a bar of its own.
  const controls = useAreaControls();
  const narrow = useNarrow();
  const topBar = (
    <TopBar
      allScopes={scopes}
      facets={facets}
      filters={filters}
      health={null}
      loading={loading}
      onChange={setFilters}
      onRefresh={() => setRefreshTick((n) => n + 1)}
    />
  );
  return (
    <div className="page page-wide trace-area">
      {/* Narrow: one button, and the panel it opens; wide: the filters right beside the tabs. */}
      {controls
        ? createPortal(
            narrow ? (
              <details className="filters-menu">
                <summary className="btn">{t("trace.topbar.filters")}</summary>
                <div className="filters-panel">{topBar}</div>
              </details>
            ) : (
              topBar
            ),
            controls,
          )
        : null}
      {path === "/trace" && <OverviewPage {...common} filters={filters} facets={facets} />}
      {path === "/trace/compare" && (
        <ComparePage
          {...common}
          filters={filters}
          facets={facets}
          onOpenSessions={(value) => {
            drillFilter = value;
            setExtra(value);
            navigate("/trace/sessions");
          }}
        />
      )}
      {path === "/trace/tools" && <ToolsPage {...common} filters={filters} />}
      {path === "/trace/sessions" && (
        <SessionsPage
          {...common}
          filters={filters}
          extraFilters={extra}
          onClearExtra={() => {
            drillFilter = {};
            setExtra({});
          }}
          onOpenDetail={(scope, id) =>
            navigate(`/trace/sessions/${encodeURIComponent(scope)}/${encodeURIComponent(id)}`)
          }
        />
      )}
      {params.scope && params.id && (
        <SessionDetailPage
          {...common}
          scope={params.scope}
          sessionId={params.id}
          onBack={() => navigate("/trace/sessions")}
        />
      )}
      {path === "/trace/memories" && <MemoriesPage {...common} filters={filters} />}
    </div>
  );
}

export default function Screen(props: RouteProps) {
  return (
    <I18nProvider>
      <TraceScreen {...props} />
    </I18nProvider>
  );
}
