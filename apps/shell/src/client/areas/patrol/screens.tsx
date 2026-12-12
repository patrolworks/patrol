import { useCallback, useEffect, useRef, useState } from "react";
import type { RouteProps } from "../types.ts";
import { fetchCard, fetchCards, fetchImprove, fetchWorkflows } from "./api.ts";
import { BoardPage } from "./components/BoardPage.tsx";
import { CardDetailPage } from "./components/CardDetailPage.tsx";
import { ImprovePage } from "./components/ImprovePage.tsx";
import { LivePage } from "./components/LivePage.tsx";
import { WorkflowsPage } from "./components/WorkflowsPage.tsx";
import { I18nProvider, useT } from "./i18n/index.tsx";
import "./styles/console.css";
import type { CardSummary, CardView, WorkflowsView } from "./types.ts";

const ACTIVE_CARD_STATES = new Set([
  "dispatch",
  "running",
  "awaiting_ci",
  "intent",
  "creating",
  "provisioning",
  "collecting",
  "reviewing",
]);

export function isActiveCardState(state: string): boolean {
  return ACTIVE_CARD_STATES.has(state);
}

const openCard = (id: string) => window.location.assign(`/patrol/cards/${encodeURIComponent(id)}`);
const openLive = () => window.location.assign("/patrol/live");
const openImprove = () => window.location.assign("/patrol/improve");
const openBoard = () => window.location.assign("/patrol");

function BoardScreenContent() {
  const { t } = useT();
  const [cards, setCards] = useState<CardSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [pendingProposals, setPendingProposals] = useState(0);
  const [workflows, setWorkflows] = useState<WorkflowsView | null>(null);
  const [partialError, setPartialError] = useState(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshTick explicitly requests a new snapshot.
  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    setLoading(true);
    setPartialError(false);
    void fetchCards(controller.signal)
      .then((list) => {
        if (cancelled) return;
        setCards(list);
        setUpdatedAt(Date.now());
        setError("");
      })
      .catch((exc) => {
        if (!cancelled) setError(exc instanceof Error ? exc.message : t("patrol.app.dataUnavailable"));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    void fetchImprove(controller.signal)
      .then((view) => {
        if (!cancelled) setPendingProposals(view.proposals.filter((p) => p.decision === "pending").length);
      })
      .catch(() => {
        if (!cancelled) setPartialError(true);
      });
    void fetchWorkflows(controller.signal)
      .then((wf) => {
        if (!cancelled) setWorkflows(wf);
      })
      .catch(() => {
        if (!cancelled) setPartialError(true);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [refreshTick, t]);

  useEffect(() => {
    const refresh = () => {
      if (!loading && document.visibilityState !== "hidden") setRefreshTick((c) => c + 1);
    };
    const timer = window.setInterval(refresh, 15_000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [loading]);

  return (
    <BoardPage
      cards={cards}
      workflows={workflows}
      loading={loading}
      error={error}
      updatedAt={updatedAt}
      pendingProposals={pendingProposals}
      partialError={partialError}
      onRefresh={() => setRefreshTick((c) => c + 1)}
      onOpenLive={openLive}
      onOpenImprove={openImprove}
      onOpenCard={openCard}
    />
  );
}

export function BoardScreen(_props: RouteProps) {
  return (
    <I18nProvider>
      <BoardScreenContent />
    </I18nProvider>
  );
}

function CardScreenContent({ cardId }: { cardId: string }) {
  const { t } = useT();
  const [view, setView] = useState<CardView | null>(null);
  const [workflows, setWorkflows] = useState<WorkflowsView | null>(null);
  const [error, setError] = useState("");
  const activeCardRef = useRef(cardId);
  activeCardRef.current = cardId;

  const reload = useCallback(() => {
    if (!cardId) return;
    const target = cardId;
    void fetchCard(target)
      .then((fresh) => {
        if (activeCardRef.current === target && fresh.summary.card === target) {
          setView(fresh);
          setError("");
        }
      })
      .catch((exc) => {
        if (activeCardRef.current === target) {
          setError(exc instanceof Error ? exc.message : t("patrol.app.dataUnavailable"));
        }
      });
  }, [cardId, t]);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    setView((prev) => (prev?.summary.card === cardId ? prev : null));
    void fetchCard(cardId, controller.signal)
      .then((fresh) => {
        if (!cancelled && fresh.summary.card === cardId) {
          setView(fresh);
          setError("");
        }
      })
      .catch((exc) => {
        if (!cancelled) setError(exc instanceof Error ? exc.message : t("patrol.app.dataUnavailable"));
      });
    void fetchWorkflows(controller.signal)
      .then((wf) => {
        if (!cancelled) setWorkflows(wf);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [cardId, t]);

  const cardIsActive = Boolean(view?.summary.card === cardId && isActiveCardState(view.summary.state));
  useEffect(() => {
    if (!cardIsActive || !cardId) return;
    let cancelled = false;
    let currentController: AbortController | null = null;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "hidden") return;
      currentController?.abort();
      currentController = new AbortController();
      void fetchCard(cardId, currentController.signal)
        .then((fresh) => {
          if (!cancelled && fresh.summary.card === cardId) setView(fresh);
        })
        .catch(() => {});
    }, 5000);
    return () => {
      cancelled = true;
      currentController?.abort();
      window.clearInterval(timer);
    };
  }, [cardIsActive, cardId]);

  return (
    <CardDetailPage
      key={cardId}
      cardId={cardId}
      view={view?.summary.card === cardId ? view : null}
      workflows={workflows}
      error={error}
      onRefresh={reload}
      onBack={openBoard}
    />
  );
}

export function CardScreen({ params }: RouteProps) {
  return (
    <I18nProvider>
      <CardScreenContent cardId={params.id ?? ""} />
    </I18nProvider>
  );
}

export function LiveScreen(_props: RouteProps) {
  return (
    <I18nProvider>
      <LivePage onOpenCard={openCard} />
    </I18nProvider>
  );
}

export function ImproveScreen(_props: RouteProps) {
  return (
    <I18nProvider>
      <ImprovePage onOpenCard={openCard} />
    </I18nProvider>
  );
}

function WorkflowsScreenContent({ initialName }: { initialName?: string }) {
  const { t } = useT();
  const [data, setData] = useState<WorkflowsView | null>(null);
  const [selectedName, setSelectedName] = useState<string | undefined>(initialName);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    setSelectedName(initialName);
  }, [initialName]);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    setLoading(true);
    void fetchWorkflows(controller.signal)
      .then((wf) => {
        if (cancelled) return;
        setData(wf);
        setError("");
      })
      .catch((exc) => {
        if (!cancelled) setError(exc instanceof Error ? exc.message : t("patrol.app.dataUnavailable"));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [t]);

  function handleSelect(name: string) {
    setSelectedName(name);
    const nextPath = `/patrol/workflows/${encodeURIComponent(name)}`;
    if (typeof window !== "undefined" && window.location.pathname !== nextPath) {
      window.history.pushState(null, "", nextPath);
    }
  }

  return (
    <WorkflowsPage
      data={data}
      {...(selectedName === undefined ? {} : { selectedName })}
      loading={loading}
      error={error}
      onSelectWorkflow={handleSelect}
    />
  );
}

export function WorkflowsScreen({ params }: RouteProps) {
  return (
    <I18nProvider>
      <WorkflowsScreenContent {...(params.name === undefined ? {} : { initialName: params.name })} />
    </I18nProvider>
  );
}
