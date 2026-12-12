import { useLabels, useT } from "../i18n/index.tsx";
import type { WorkflowsView } from "../types.ts";
import { GraphCanvas } from "./GraphCanvas.tsx";
import { workflowGraph } from "./workflow-graph.ts";

/** Read-only page showing every configured workflow on the left and its static model graph on the right. */
export function WorkflowsPage({
  data,
  selectedName,
  loading,
  error,
  onSelectWorkflow,
}: {
  data: WorkflowsView | null;
  selectedName?: string;
  loading: boolean;
  error: string;
  onSelectWorkflow(name: string): void;
}) {
  const { t } = useT();
  const { stageLabel } = useLabels();
  const workflows = data?.workflows ?? [];
  const selected =
    workflows.find((item) => item.name === selectedName) ??
    workflows.find((item) => item.name === data?.default || item.default) ??
    workflows[0] ??
    null;

  const model = selected
    ? workflowGraph(selected, {
        issueTitle: t("patrol.workflows.issueNode"),
        issueDetail: stageLabel("Backlog"),
        decision: (phase) => t("patrol.graph.decision", { phase }),
        decisionDetail: t("patrol.workflows.decisionDetail"),
        reviewerTitle: t("patrol.workflows.reviewer"),
        fallbackTitle: t("patrol.workflows.reviewerFallback"),
        deliveryTitle: t("patrol.graph.delivery"),
        deliveryDetail: t("patrol.workflows.deliveryDetail"),
        contextNone: t("patrol.graph.contextNone"),
        rubric: (name) => t("patrol.workflows.rubricTag", { name }),
      })
    : null;

  return (
    <main className="page">
      <header className="page-head">
        <div>
          <h1>{t("patrol.workflows.title")}</h1>
          <div className="cell-sub">{t("patrol.workflows.subtitle")}</div>
        </div>
      </header>
      {error && (
        <div className="callout error" role="alert">
          {error}
        </div>
      )}

      {loading && !data ? (
        <section className="panel" aria-busy="true">
          <div className="panel-body">
            <div className="skeleton-block" />
          </div>
        </section>
      ) : !selected || !model ? (
        <section className="panel">
          <div className="panel-body">
            <div className="empty-state">{t("patrol.workflows.empty")}</div>
          </div>
        </section>
      ) : (
        <div className="workflows-layout">
          <aside className="panel workflow-list-panel" aria-label={t("patrol.workflows.listLabel")}>
            <div className="panel-head">
              <h2>{t("patrol.workflows.listTitle")}</h2>
            </div>
            <div className="workflow-list">
              {workflows.map((wf) => {
                const isCurrent = wf.name === selected.name;
                const isDefault = wf.default || wf.name === data?.default;
                return (
                  <a
                    key={wf.name}
                    href={`/patrol/workflows/${encodeURIComponent(wf.name)}`}
                    className={`workflow-item${isCurrent ? " active" : ""}`}
                    aria-current={isCurrent ? "page" : undefined}
                    onClick={(event) => {
                      event.preventDefault();
                      onSelectWorkflow(wf.name);
                    }}
                  >
                    <div className="workflow-item-head">
                      <strong>{wf.name}</strong>
                      {isDefault && <span className="badge neutral">{t("patrol.workflows.defaultBadge")}</span>}
                    </div>
                    {wf.description && <div className="cell-sub">{wf.description}</div>}
                  </a>
                );
              })}
            </div>
          </aside>

          <section className="panel workflow-detail-panel">
            <div className="panel-head">
              <div>
                <h2>{selected.name}</h2>
                {selected.description && <div className="cell-sub">{selected.description}</div>}
              </div>
              <div className="metric-strip">
                <span className="badge neutral">
                  {t("patrol.workflows.handoff", { value: t(`patrol.workflows.handoff_${selected.handoff}`) })}
                </span>
                <span className="badge neutral">
                  {t("patrol.workflows.attempts", { count: selected.maxReviewAttempts })}
                </span>
                <span className="badge neutral">
                  {t("patrol.workflows.enabledThrough", { phase: selected.enabledThrough })}
                </span>
              </div>
            </div>
            <div className="panel-body">
              <GraphCanvas
                nodes={model.nodes}
                edges={model.edges}
                groups={model.groups}
                width={model.width}
                height={model.height}
                svgAriaLabel={t("patrol.workflows.graphLabel", { name: selected.name })}
                viewportAriaLabel={t("patrol.graph.pipeline")}
                animateFlow={false}
                legend={
                  <>
                    <span className="legend-item">
                      <span className="legend-swatch idle" aria-hidden="true" />
                      <span>{t("patrol.workflows.legendIdle")}</span>
                    </span>
                    <span className="legend-item">
                      <span className="legend-swatch solid-edge" aria-hidden="true" />
                      <span>{t("patrol.workflows.legendPrimary")}</span>
                    </span>
                    <span className="legend-item">
                      <span className="legend-swatch dashed-edge" aria-hidden="true" />
                      <span>{t("patrol.workflows.legendFallback")}</span>
                    </span>
                  </>
                }
              />
            </div>
          </section>
        </div>
      )}
    </main>
  );
}
