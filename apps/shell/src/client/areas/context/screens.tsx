import { useCallback, useEffect, useState } from "react";
import type { RouteProps } from "../types.ts";
import {
  ApiError,
  listRepositories,
  listSnapshots,
  type Repository,
  readDocument,
  readSnapshot,
  repositoryPath,
  type Snapshot,
  type SnapshotDetail,
} from "./api.ts";
import { apiError, I18nProvider, type T, useT } from "./i18n/index.tsx";
import { ErrorPanel, LoadingPanel, RepositoryList, SnapshotDetailView, SnapshotList } from "./views.tsx";

const open = (path: string) => window.location.assign(path);

function errorText(exc: unknown, t: T): string {
  return exc instanceof ApiError ? apiError(exc, t) : t("context.loadError");
}

function Repositories() {
  const { t } = useT();
  const [repositories, setRepositories] = useState<Repository[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    listRepositories(controller.signal)
      .then((result) => {
        setRepositories(result.repositories);
        setError("");
      })
      .catch((exc: unknown) => {
        if (!controller.signal.aborted) setError(errorText(exc, t));
      });
    return () => controller.abort();
  }, [t]);
  if (error !== "") return <ErrorPanel message={error} />;
  if (repositories === null) return <LoadingPanel />;
  return (
    <RepositoryList
      repositories={repositories}
      onOpen={(repo) => open(`/context/repositories/${repositoryPath(repo)}`)}
    />
  );
}

export function RepositoriesScreen(_props: RouteProps) {
  return (
    <I18nProvider>
      <Repositories />
    </I18nProvider>
  );
}

function Snapshots({ repo }: { repo: string }) {
  const { t } = useT();
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const load = useCallback(
    (cursor: string | null) => {
      const controller = new AbortController();
      setLoading(true);
      listSnapshots(repo, cursor, controller.signal)
        .then((result) => {
          setSnapshots((current) => [...current, ...result.snapshots]);
          setNext(result.next);
          setLoaded(true);
          setError("");
        })
        .catch((exc: unknown) => {
          if (!controller.signal.aborted) setError(errorText(exc, t));
        })
        .finally(() => {
          if (!controller.signal.aborted) setLoading(false);
        });
      return () => controller.abort();
    },
    [repo, t],
  );
  useEffect(() => load(null), [load]);
  if (error !== "") return <ErrorPanel message={error} />;
  if (!loaded) return <LoadingPanel />;
  return (
    <SnapshotList
      repo={repo}
      snapshots={snapshots}
      hasMore={next !== null}
      loading={loading}
      onMore={() => void load(next)}
      onOpen={(sha) => open(`/context/repositories/${repositoryPath(repo)}/snapshots/${encodeURIComponent(sha)}`)}
    />
  );
}

export function SnapshotsScreen({ params }: RouteProps) {
  const repo = `${params.owner ?? ""}/${params.name ?? ""}`;
  return (
    <I18nProvider>
      <Snapshots repo={repo} />
    </I18nProvider>
  );
}

function SnapshotView({ repo, sha }: { repo: string; sha: string }) {
  const { t } = useT();
  const [detail, setDetail] = useState<SnapshotDetail | null>(null);
  const [error, setError] = useState("");
  const [text, setText] = useState<{ path: string; body: string } | null>(null);
  const [loadingText, setLoadingText] = useState(false);
  const [textError, setTextError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    readSnapshot(repo, sha, controller.signal)
      .then((result) => {
        setDetail(result);
        setError("");
      })
      .catch((exc: unknown) => {
        if (!controller.signal.aborted) setError(errorText(exc, t));
      });
    return () => controller.abort();
  }, [repo, sha, t]);
  const openDocument = (path: string) => {
    setLoadingText(true);
    setTextError("");
    readDocument(repo, sha, path)
      .then((body) => setText({ path, body }))
      .catch((exc: unknown) => setTextError(errorText(exc, t)))
      .finally(() => setLoadingText(false));
  };
  if (error !== "") return <ErrorPanel message={error} />;
  if (detail === null) return <LoadingPanel />;
  return (
    <SnapshotDetailView
      repo={repo}
      detail={detail}
      text={text}
      loadingText={loadingText}
      error={textError}
      onOpenDocument={openDocument}
      onCloseDocument={() => setText(null)}
    />
  );
}

export function SnapshotScreen({ params }: RouteProps) {
  const repo = `${params.owner ?? ""}/${params.name ?? ""}`;
  return (
    <I18nProvider>
      <SnapshotView repo={repo} sha={params.sha ?? ""} />
    </I18nProvider>
  );
}
