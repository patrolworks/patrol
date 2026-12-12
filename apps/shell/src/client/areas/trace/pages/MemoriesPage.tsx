import { type FormEvent, useEffect, useMemo, useState } from "react";
import { formatDateTime } from "../analytics/format";
import { ApiError } from "../api/client";
import { listMemories, recallMemories } from "../api/queries";
import type { ListedMemory, RecallMemoriesResponse } from "../api/types";
import { EmptyState } from "../components/EmptyState";
import type { GlobalFilters } from "../components/TopBar";
import { useT } from "../i18n/index";

export function MemoriesPage(props: {
  filters: GlobalFilters;
  refreshTick: number;
  onUnauthorized: () => void;
  onLoadingChange: (loading: boolean) => void;
}) {
  const { t } = useT();
  const [mode, setMode] = useState<"browse" | "recall">("browse");
  const [tagInput, setTagInput] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [recallQuery, setRecallQuery] = useState("");
  const [memories, setMemories] = useState<ListedMemory[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [recallResult, setRecallResult] = useState<RecallMemoriesResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  /** Whether the first answer of the list already arrived: before it, "no memory" is not a fact yet. */
  const [loaded, setLoaded] = useState(false);

  const { onLoadingChange, onUnauthorized } = props;
  // One repository at a time, and all of them to start with: the page never opens on an empty alphabetical first one.
  const [scope, setScope] = useState<string>("");

  const tags = useMemo(
    () =>
      tagInput
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean),
    [tagInput],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: the list is fetched for the repository chosen, the tags and the tick
  useEffect(() => {
    if (mode !== "browse" || props.filters.scopes.length === 0 || props.refreshTick < 0) return;
    const controller = new AbortController();
    onLoadingChange(true);
    setError(null);
    // "All repositories" is the default: one query per repository, merged by date, so the page never opens empty because
    // the first name in the alphabet happens to have nothing.
    const chosen = scope === "" ? props.filters.scopes : [scope];
    const ask = (slug: string) =>
      listMemories(
        {
          scope: slug,
          ...(tags.length ? { tags } : {}),
          ...(sessionId.trim() ? { sessionId: sessionId.trim() } : {}),
          limit: 50,
        },
        controller.signal,
      );
    Promise.all(chosen.map((slug) => ask(slug)))
      .then((results) => {
        const all = results.flatMap((res) => res.memories);
        all.sort((left, right) => (right.occurredAt ?? "").localeCompare(left.occurredAt ?? ""));
        setMemories(all);
        // A cursor is only meaningful inside one repository: with all of them there is no "next page".
        setNextCursor(chosen.length === 1 ? (results[0]?.nextCursor ?? null) : null);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : t("trace.memories.listFailed"));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          onLoadingChange(false);
          setLoaded(true);
        }
      });

    return () => controller.abort();
  }, [mode, props.filters.scopes, props.refreshTick, tags, sessionId, onLoadingChange, onUnauthorized, t]);

  async function runRecall(e: FormEvent) {
    e.preventDefault();
    const q = recallQuery.trim();
    if (!q || !tags.length) {
      setError(t("trace.memories.needTag"));
      return;
    }
    onLoadingChange(true);
    setError(null);
    try {
      const res = await recallMemories({
        scope: scope === "" ? (props.filters.scopes[0] ?? "") : scope,
        query: q,
        tags,
      });
      setRecallResult(res);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setError(err instanceof Error ? err.message : t("trace.memories.searchFailed"));
    } finally {
      onLoadingChange(false);
    }
  }

  async function loadMore() {
    if (!nextCursor) return;
    const res = await listMemories({
      scope,
      ...(tags.length ? { tags } : {}),
      ...(sessionId.trim() ? { sessionId: sessionId.trim() } : {}),
      limit: 50,
      cursor: nextCursor,
    });
    setMemories((prev) => [...prev, ...res.memories]);
    setNextCursor(res.nextCursor);
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("trace.memories.title")}</h1>
        </div>
        <div className="topbar-controls">
          <button
            type="button"
            className={`btn${mode === "browse" ? " btn-active" : ""}`}
            onClick={() => setMode("browse")}
          >
            {t("trace.memories.browse")}
          </button>
          <button
            type="button"
            className={`btn${mode === "recall" ? " btn-active" : ""}`}
            onClick={() => setMode("recall")}
          >
            {t("trace.memories.recall")}
          </button>
        </div>
      </div>

      <div className="panel">
        <div className="topbar-controls">
          <label className="stat-label">
            {t("trace.memories.tags")}{" "}
            <input
              className="input mono"
              placeholder={t("trace.memories.tagsPlaceholder")}
              value={tagInput}
              onChange={(e) => setTagInput(e.target.value)}
            />
          </label>
          {mode === "browse" && (
            <label className="stat-label">
              {t("trace.memories.session")}{" "}
              <input
                className="input mono"
                placeholder={t("trace.memories.sessionPlaceholder")}
                value={sessionId}
                onChange={(e) => setSessionId(e.target.value)}
              />
            </label>
          )}
          {mode === "recall" && (
            <form onSubmit={runRecall} className="inline-gap">
              <input
                className="input"
                aria-label={t("trace.memories.query")}
                placeholder={t("trace.memories.queryPlaceholder")}
                value={recallQuery}
                onChange={(e) => setRecallQuery(e.target.value)}
              />
              <button type="submit" className="btn btn-primary">
                {t("trace.memories.search")}
              </button>
            </form>
          )}
        </div>
      </div>

      {/* No memory in any repository: there is nothing to filter, only the step that makes one appear. */}
      {memories.length === 0 && loaded ? (
        <EmptyState title={t("trace.memories.emptyTitle")} detail={t("trace.memories.emptyDetail")} />
      ) : null}
      {memories.length > 0 && props.filters.scopes.length > 1 && (
        <div className="filters-row">
          <label className="field">
            <span>{t("trace.memories.scope")}</span>
            <select className="select" value={scope} onChange={(event) => setScope(event.target.value)}>
              <option value="">{t("trace.memories.allRepositories")}</option>
              {props.filters.scopes.map((slug) => (
                <option key={slug} value={slug}>
                  {slug}
                </option>
              ))}
            </select>
          </label>
        </div>
      )}

      {error && (
        <div className="alert-banner error" role="alert">
          {error}
        </div>
      )}

      {memories.length === 0 && loaded ? null : mode === "browse" ? (
        memories.length === 0 ? (
          <EmptyState title={t("trace.memories.emptyTitle")} detail={t("trace.memories.emptyDetail")} />
        ) : (
          <div className="stack-md">
            <MemoryList memories={memories} />
            {nextCursor && (
              <div>
                <button type="button" className="btn" onClick={loadMore}>
                  {t("trace.memories.loadMore")}
                </button>
              </div>
            )}
          </div>
        )
      ) : recallResult === null ? (
        <EmptyState title={t("trace.memories.readyTitle")} detail={t("trace.memories.readyDetail")} />
      ) : (
        <div className="stack-md">
          {recallResult.memories.map((m) => (
            <div className="panel" key={m.documentId}>
              <div className="panel-header">
                <strong className="mono">{m.documentId}</strong>
                <span className="badge num">
                  {t("trace.memories.score", {
                    value: m.score.toFixed(2).replace(".", ","),
                  })}
                </span>
              </div>
              <p className="memory-body">{m.text}</p>
              <div className="stack-row-sm">
                {m.tags.map((t) => (
                  <span key={t} className="badge mono">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </>
  );
}

export function MemoryList({ memories }: { memories: ListedMemory[] }) {
  const { t } = useT();
  return (
    <>
      {memories.map((m) => (
        <div className="panel" key={m.documentId}>
          <div className="panel-header">
            <div>
              <strong className="mono">{m.documentId}</strong>
              <span className="stat-sub ml-md">
                {formatDateTime(m.occurredAt)}
                {m.sessionId ? t("trace.memories.sessionSuffix", { id: m.sessionId }) : ""}
              </span>
            </div>
          </div>
          <p className="memory-body">{m.content}</p>
          <div className="stack-row-sm">
            {m.tags.map((t) => (
              <span key={t} className="badge mono">
                {t}
              </span>
            ))}
            {m.context && <span className="stat-sub">{t("trace.memories.context", { value: m.context })}</span>}
          </div>
        </div>
      ))}
    </>
  );
}
