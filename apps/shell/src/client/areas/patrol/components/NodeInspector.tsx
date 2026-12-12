import { useEffect, useState } from "react";
import { useModuleActive } from "../../../modules.tsx";
import { fetchArtifact, fetchInputArtifact } from "../api.ts";
import { shortHash, shortProfile, verdictSummary } from "../compare.ts";
import { stateTone } from "../format.ts";
import { type Key, useLabels, useT } from "../i18n/index.tsx";
import { createRequestGuard } from "../request-guard.ts";
import type { Candidate, CardView, Round, Run, StageView } from "../types.ts";
import type { GraphNode } from "./LifecycleGraph.tsx";

const VIEWABLE_ARTIFACTS = new Set(["spec", "plan", "build-report", "patch"]);
const READABLE_INPUTS = new Set([
  "memory",
  "handoff",
  "impact",
  "context",
  "codebase",
  "repo",
  "spec",
  "plan",
  "feedback",
  "issue",
]);
const INPUT_KEYS: Record<string, string> = {
  memory: "patrol.detail.input.memory",
  handoff: "patrol.detail.input.handoff",
  impact: "patrol.detail.input.impact",
  context: "patrol.detail.input.codebase",
  codebase: "patrol.detail.input.codebase",
  repo: "patrol.detail.input.repo",
};

type TextLoader = (signal: AbortSignal) => Promise<string>;

function traceSessionPath(raw: string | null | undefined): string | null {
  if (!raw) return null;
  if (raw.startsWith("/trace/sessions/")) return raw;
  try {
    const parsed = new URL(raw);
    if (parsed.pathname.startsWith("/sessions/")) return `/trace${parsed.pathname}`;
  } catch {}
  return null;
}

function resolveTarget(
  view: CardView,
  node: GraphNode,
  selectedRound?: Round | null,
): {
  stage: StageView | null;
  round: Round | null;
  candidate: Candidate | null;
} {
  const stage = node.phase ? (view.stages.find((s) => s.phase === node.phase) ?? null) : null;
  const round = selectedRound ?? stage?.rounds.at(-1) ?? null;
  const candidate = node.slot ? (round?.candidates.find((c) => c.slot === node.slot) ?? null) : null;
  return { stage, round, candidate };
}

function RunMetrics({ run }: { run: Run }) {
  const { t } = useT();
  const { formatDuration, formatEpoch, formatTokens, formatUsd } = useLabels();
  return (
    <dl className="kv-grid">
      <dt>{t("patrol.detail.duration")}</dt>
      <dd className="num">{formatDuration(run.seconds)}</dd>
      <dt>{t("patrol.detail.tokens")}</dt>
      <dd className="num">{formatTokens(run.tokens)}</dd>
      {(run.cacheReadTokens ?? 0) > 0 && (
        <>
          <dt>{t("patrol.detail.cacheRead")}</dt>
          <dd className="num">{formatTokens(run.cacheReadTokens ?? 0)}</dd>
        </>
      )}
      {(run.reasoningTokens ?? 0) > 0 && (
        <>
          <dt>{t("patrol.detail.reasoning")}</dt>
          <dd className="num">{formatTokens(run.reasoningTokens ?? 0)}</dd>
        </>
      )}
      <dt>{t("patrol.detail.cost")}</dt>
      <dd className="num">{formatUsd(run.costUsd)}</dd>
      <dt>{t("patrol.detail.start")}</dt>
      <dd className="num">{formatEpoch(run.startedAt)}</dd>
    </dl>
  );
}

export function NodeInspector({
  node,
  view,
  selectedRound,
  onClose,
  onCompareArtifacts,
}: {
  node: GraphNode;
  view: CardView;
  selectedRound?: Round | null;
  onClose(): void;
  onCompareArtifacts?(phase: string, leftSlot: string): void;
}) {
  const { t } = useT();
  const { formatEpoch, stateLabel } = useLabels();
  const traceActive = useModuleActive("tracepatrol");
  const tracePath = traceActive ? traceSessionPath(view.traceUrl) : null;
  const [previewTitle, setPreviewTitle] = useState("");
  const [previewBody, setPreviewBody] = useState("");
  const [previewState, setPreviewState] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [previewGuard] = useState(createRequestGuard);

  const { stage, round, candidate } = resolveTarget(view, node, selectedRound);
  const canCompare =
    Boolean(node.phase && candidate && round && round.candidates.length >= 2) && Boolean(onCompareArtifacts);

  useEffect(() => () => previewGuard.cancel(), [previewGuard]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  function closePreview() {
    previewGuard.cancel();
    setPreviewState("idle");
  }

  async function loadPreview(title: string, loader: TextLoader, errorMessage: string) {
    const req = previewGuard.begin();
    setPreviewTitle(title);
    setPreviewState("loading");
    try {
      const text = await loader(req.signal);
      if (!req.isCurrent()) return;
      setPreviewBody(text);
      setPreviewState("ready");
    } catch {
      if (!req.isCurrent()) return;
      setPreviewBody(errorMessage);
      setPreviewState("error");
    }
  }

  function openOutput(executionId: string, kind: string) {
    return loadPreview(
      t("patrol.detail.outputTitle", { kind }),
      (signal) => fetchArtifact(executionId, kind, signal),
      t("patrol.detail.artifactFailed"),
    );
  }

  function openInput(kind: string, artifactId: string) {
    return loadPreview(
      INPUT_KEYS[kind] ? t(INPUT_KEYS[kind] as Key) : kind,
      (signal) => fetchInputArtifact(view.summary.card, artifactId, signal),
      t("patrol.detail.contextFailed"),
    );
  }

  const activeRun: Run | null = node.kind === "review" ? (candidate?.review ?? null) : (candidate?.run ?? null);
  const badgeDetail =
    node.kind === "candidate" && candidate
      ? candidate.winner
        ? t("patrol.common.winner")
        : candidate.eligible === false
          ? t("patrol.common.eliminated")
          : candidate.run.state
      : node.detail;
  const badgeClass =
    node.kind === "candidate" && candidate
      ? candidate.winner
        ? "ok"
        : candidate.eligible === false
          ? "error"
          : stateTone(candidate.run.state)
      : node.tone === "winner"
        ? "ok"
        : node.tone === "eliminated"
          ? "error"
          : node.tone === "active"
            ? "warn"
            : "neutral";

  return (
    <aside className="inspector-panel" aria-label={t("patrol.detail.inspectorLabel", { title: node.title })}>
      <div className="inspector-head">
        <div>
          <h3 className="inspector-title">{node.title}</h3>
          <div className="chip-row">
            <span className={`badge ${badgeClass}`}>{badgeDetail}</span>
            {stage && stage.rounds.length > 1 && round && (
              <span className="badge neutral num">
                {t("patrol.card.roundTag", { generation: round.generation, attempt: round.attempt })}
              </span>
            )}
          </div>
        </div>
        <button type="button" className="ghost" onClick={onClose}>
          {t("patrol.common.close")}
        </button>
      </div>

      {node.kind === "issue" && (
        <div className="inspector-section">
          <dl className="kv-grid">
            <dt>{t("patrol.detail.repository")}</dt>
            <dd>{view.summary.repo}</dd>
            <dt>{t("patrol.detail.stage")}</dt>
            <dd>{view.summary.stage}</dd>
            <dt>{t("patrol.detail.state")}</dt>
            <dd>{stateLabel(view.summary.state)}</dd>
            <dt>{t("patrol.detail.updated")}</dt>
            <dd className="num">{formatEpoch(view.summary.updatedAt)}</dd>
          </dl>
          {view.summary.reason && <p className="cell-sub">{view.summary.reason}</p>}
        </div>
      )}

      {node.kind === "delivery" && (
        <div className="inspector-section">
          {view.pr ? (
            <dl className="kv-grid">
              <dt>{t("patrol.detail.destination")}</dt>
              <dd>
                {view.pr.branch ? <code>{view.pr.branch}</code> : t("patrol.card.prNumber", { number: view.pr.number })}
              </dd>
              <dt>{t("patrol.detail.status")}</dt>
              <dd>{stateLabel(view.pr.status)}</dd>
              <dt>{t("patrol.detail.checks")}</dt>
              <dd>{view.pr.checks ? stateLabel(view.pr.checks) : "—"}</dd>
            </dl>
          ) : (
            <p className="cell-sub">{t("patrol.detail.deliveryNotStarted")}</p>
          )}
        </div>
      )}

      {node.kind === "deploy" && (
        <div className="inspector-section">
          <dl className="kv-grid">
            <dt>{t("patrol.detail.status")}</dt>
            <dd>{stateLabel(view.deploy.status)}</dd>
          </dl>
          {view.deploy.message && <p className="cell-sub">{view.deploy.message}</p>}
        </div>
      )}

      {node.kind === "decision" && round && (
        <div className="inspector-section">
          <p className="verdict-copy">{round.verdict.text}</p>
          {(() => {
            const summary = verdictSummary(round);
            return (
              <>
                {summary.decisiveLabels.length > 0 && (
                  <div className="inspector-block">
                    <div className="inspector-label">{t("patrol.detail.criteria")}</div>
                    <div className="chip-row">
                      {summary.decisiveLabels.map((label) => (
                        <span key={label} className="badge accent">
                          {t(label as Key)}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                <div className="inspector-block">
                  <div className="inspector-label">{t("patrol.detail.ranking")}</div>
                  <div className="rank-list">
                    {round.candidates.map((item) => (
                      <div key={item.slot} className={`rank-row${item.winner ? " winner" : ""}`}>
                        <span>{t("patrol.candidate.name", { slot: item.slot })}</span>
                        <span className="num">
                          {item.winner
                            ? t("patrol.detail.winnerScore", { score: item.total ?? "—" })
                            : item.eligible === false
                              ? t("patrol.common.eliminated")
                              : (item.total ?? "—")}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </>
            );
          })()}
        </div>
      )}

      {(node.kind === "candidate" || node.kind === "review") && activeRun && (
        <>
          <div className="inspector-section">
            <div className="inspector-label">{t("patrol.detail.recipe")}</div>
            <dl className="kv-grid">
              <dt>{t("patrol.detail.harness")}</dt>
              <dd>{activeRun.harness}</dd>
              <dt>{t("patrol.detail.model")}</dt>
              <dd>
                {activeRun.modelEffective && activeRun.modelEffective !== activeRun.model
                  ? `${activeRun.model} → ${activeRun.modelEffective}`
                  : activeRun.model}
              </dd>
              <dt>{t("patrol.detail.effort")}</dt>
              <dd>{activeRun.effort ?? t("patrol.detail.defaultEffort")}</dd>
              <dt>{t("patrol.detail.profileSkill")}</dt>
              <dd>
                {shortProfile(activeRun.profile) || t("patrol.detail.defaultEffort")}{" "}
                {activeRun.profileHash ? <code className="mono">{shortHash(activeRun.profileHash)}</code> : null}
              </dd>
              <dt>{t("patrol.detail.skillsUsed")}</dt>
              <dd>{activeRun.skillsUsed && activeRun.skillsUsed.length > 0 ? activeRun.skillsUsed.join(", ") : "—"}</dd>
              {node.kind === "candidate" && (
                <>
                  <dt>{t("patrol.detail.memory")}</dt>
                  <dd>
                    {activeRun.memoryUsed === true
                      ? t("patrol.detail.memoryOn")
                      : activeRun.memoryUsed === false
                        ? t("patrol.detail.memoryOff")
                        : "—"}
                  </dd>
                  <dt>{t("patrol.detail.context")}</dt>
                  <dd>
                    {activeRun.contextUsed === true
                      ? t("patrol.detail.contextOn")
                      : activeRun.contextUsed === false
                        ? t("patrol.detail.contextOff")
                        : "—"}
                  </dd>
                </>
              )}
            </dl>

            {activeRun.inputs && activeRun.inputs.length > 0 && (
              <div className="inspector-block">
                <div className="inspector-label">{t("patrol.detail.contextProvided")}</div>
                <div className="artifact-actions">
                  {activeRun.inputs.map((inp) =>
                    READABLE_INPUTS.has(inp.kind) ? (
                      <button
                        key={`${inp.kind}-${inp.id}`}
                        type="button"
                        onClick={() => void openInput(inp.kind, inp.id)}
                      >
                        {INPUT_KEYS[inp.kind] ? t(INPUT_KEYS[inp.kind] as Key) : inp.kind}
                      </button>
                    ) : (
                      <span key={`${inp.kind}-${inp.id}`} className="badge neutral">
                        {INPUT_KEYS[inp.kind] ? t(INPUT_KEYS[inp.kind] as Key) : inp.kind}
                      </span>
                    ),
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="inspector-section">
            <div className="inspector-label">{t("patrol.detail.metrics")}</div>
            <RunMetrics run={activeRun} />
          </div>

          {node.kind === "candidate" && (
            <div className="inspector-section">
              <div className="inspector-label">{t("patrol.detail.artifacts")}</div>
              <div className="artifact-actions">
                {activeRun.artifacts
                  .filter((kind) => VIEWABLE_ARTIFACTS.has(kind))
                  .map((kind) => (
                    <button key={kind} type="button" onClick={() => void openOutput(activeRun.executionId, kind)}>
                      {kind}
                    </button>
                  ))}
                {canCompare && node.phase && candidate && (
                  <button
                    type="button"
                    className="primary"
                    onClick={() => onCompareArtifacts?.(node.phase as string, candidate.slot)}
                  >
                    {t("patrol.detail.compareArtifacts")}
                  </button>
                )}
              </div>
            </div>
          )}

          {candidate?.review && (
            <div className="inspector-section">
              <div className="inspector-label">
                {t("patrol.candidate.review")}{" "}
                <span className={`badge ${stateTone(candidate.review.state)}`}>
                  {stateLabel(candidate.review.state)}
                </span>
              </div>
              {candidate.review.summary && <p className="cell-sub">{candidate.review.summary}</p>}
              {candidate.review.findings.length > 0 && (
                <div className="finding-list">
                  {candidate.review.findings.map((f) => (
                    <div className="finding-item" key={`${f.severity}-${f.category}-${f.summary}-${f.location}`}>
                      <span
                        className={`badge ${f.severity === "blocking" ? "error" : f.severity === "major" ? "warn" : "neutral"}`}
                      >
                        {f.severity}
                      </span>{" "}
                      <span>{f.summary}</span> {f.location ? <code>{f.location}</code> : null}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tracePath && (
            <div className="inspector-section">
              <a className="ext-link" href={tracePath}>
                {t("patrol.detail.openTrace")}
              </a>
            </div>
          )}
        </>
      )}

      {previewState !== "idle" && (
        <div className="inspector-section">
          <div className="snippet">
            <div className="snippet-head">
              <span>{previewTitle}</span>
              <button type="button" onClick={closePreview}>
                {t("patrol.detail.hide")}
              </button>
            </div>
            {previewState === "loading" ? (
              <div className="skeleton-block" aria-busy="true" />
            ) : (
              <pre>{previewBody}</pre>
            )}
          </div>
        </div>
      )}
    </aside>
  );
}
