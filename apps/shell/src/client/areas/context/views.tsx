import { Fields } from "../../fields.tsx";
import { type Repository, repositoryPath, type Snapshot, type SnapshotDetail } from "./api.ts";
import { useT } from "./i18n/index.tsx";

const shortSha = (sha: string) => sha.slice(0, 7);
const MISSING = "—";

export function ErrorPanel({ message }: { message: string }) {
  return (
    <section className="panel">
      <div className="panel-body">
        <div className="callout error" role="alert">
          {message}
        </div>
      </div>
    </section>
  );
}

export function LoadingPanel() {
  const { t } = useT();
  return (
    <section className="panel">
      <div className="panel-body">{t("context.loading")}</div>
    </section>
  );
}

export function RepositoryList({
  repositories,
  onOpen,
}: {
  repositories: readonly Repository[];
  onOpen(repo: string): void;
}) {
  const { t, format } = useT();
  return (
    <section className="page">
      <div className="page-head">
        <h1>{t("context.repositories.heading")}</h1>
        <span className="panel-meta">{t("context.repositories.intro")}</span>
      </div>
      <div className="panel-body">
        {repositories.length === 0 ? (
          <p className="panel-meta">{t("context.repositories.empty")}</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("context.columns.repository")}</th>
                <th className="num">{t("context.columns.snapshots")}</th>
                <th>{t("context.columns.latest")}</th>
              </tr>
            </thead>
            <tbody>
              {repositories.map((repository) => (
                <tr
                  key={repository.repo}
                  className="clickable"
                  tabIndex={0}
                  onClick={() => onOpen(repository.repo)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      onOpen(repository.repo);
                    }
                  }}
                >
                  <td className="mono">{repository.repo}</td>
                  <td className="num">{format.number(repository.snapshots)}</td>
                  <td>
                    {repository.latest === null ? (
                      MISSING
                    ) : (
                      <Fields items={[shortSha(repository.latest.sha), format.dateTime(repository.latest.at)]} />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

export function SnapshotList({
  repo,
  snapshots,
  hasMore,
  loading,
  onOpen,
  onMore,
}: {
  repo: string;
  snapshots: readonly Snapshot[];
  hasMore: boolean;
  loading: boolean;
  onOpen(sha: string): void;
  onMore(): void;
}) {
  const { t, format } = useT();
  return (
    <section className="page">
      <div className="page-head">
        <h1>{t("context.snapshots.heading", { repo })}</h1>
        <a className="chip" href="/context">
          {t("context.back")}
        </a>
      </div>
      <div className="panel-body">
        {snapshots.length === 0 ? (
          <p className="panel-meta">{t("context.snapshots.empty")}</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("context.columns.commit")}</th>
                <th>{t("context.columns.analyzedAt")}</th>
                <th className="num">{t("context.columns.files")}</th>
                <th className="num">{t("context.columns.imports")}</th>
                <th className="num">{t("context.columns.cycles")}</th>
              </tr>
            </thead>
            <tbody>
              {snapshots.map((snapshot) => (
                <tr
                  key={snapshot.sha}
                  className="clickable"
                  tabIndex={0}
                  onClick={() => onOpen(snapshot.sha)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      onOpen(snapshot.sha);
                    }
                  }}
                >
                  <td className="mono">{shortSha(snapshot.sha)}</td>
                  <td>{format.dateTime(snapshot.at)}</td>
                  <td className="num">{format.number(snapshot.files)}</td>
                  <td className="num">{format.number(snapshot.imports)}</td>
                  <td className="num">{format.number(snapshot.cycles)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {hasMore ? (
          <button type="button" className="chip" onClick={onMore} disabled={loading}>
            {t("context.snapshots.more")}
          </button>
        ) : null}
      </div>
    </section>
  );
}

export function SnapshotDetailView({
  repo,
  detail,
  text,
  loadingText,
  error,
  onOpenDocument,
  onCloseDocument,
}: {
  repo: string;
  detail: SnapshotDetail;
  text: { path: string; body: string } | null;
  loadingText: boolean;
  error: string;
  onOpenDocument(path: string): void;
  onCloseDocument(): void;
}) {
  const { t, format } = useT();
  const { summary } = detail;
  return (
    <section className="panel">
      <div className="panel-head">
        <h1>{t("context.snapshot.heading", { sha: shortSha(detail.sha) })}</h1>
        <span className="panel-meta mono">{detail.sha}</span>
        <a className="chip" href={`/context/repositories/${repositoryPath(repo)}`}>
          {t("context.back")}
        </a>
      </div>
      <div className="panel-body">
        <h2>{t("context.snapshot.summary")}</h2>
        <table className="data-table">
          <thead>
            <tr>
              <th>{t("context.columns.files")}</th>
              <th>{t("context.columns.imports")}</th>
              <th>{t("context.columns.cycles")}</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td className="num">{format.number(summary.files)}</td>
              <td className="num">{format.number(summary.imports)}</td>
              <td className="num">{format.number(summary.cycles)}</td>
            </tr>
          </tbody>
        </table>
        <h2>{t("context.snapshot.signals")}</h2>
        {summary.signals.length === 0 ? (
          <p className="panel-meta">{t("context.snapshot.noSignals")}</p>
        ) : (
          <p>
            {summary.signals.map((signal) => (
              <span className="chip" key={signal}>
                {signal}
              </span>
            ))}
          </p>
        )}
        <h2>{t("context.snapshot.documents")}</h2>
        {detail.documents.length === 0 ? (
          <p className="panel-meta">{t("context.snapshot.noDocuments")}</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("context.columns.document")}</th>
                <th>{t("context.columns.kind")}</th>
                <th className="num">{t("context.columns.bytes")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {detail.documents.map((document) => (
                <tr key={document.path}>
                  <td className="mono">{document.path}</td>
                  <td>{document.kind}</td>
                  <td className="num">{format.number(document.bytes)}</td>
                  <td>
                    <button type="button" className="chip" onClick={() => onOpenDocument(document.path)}>
                      {t("context.snapshot.open")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {loadingText ? <p className="panel-meta">{t("context.loading")}</p> : null}
        {error === "" ? null : (
          <p className="callout error" role="alert">
            {error}
          </p>
        )}
        {text === null ? null : (
          <figure className="snippet">
            <figcaption className="snippet-head">
              <span className="mono">{t("context.snapshot.viewing", { path: text.path })}</span>
              <button type="button" className="chip" onClick={onCloseDocument}>
                {t("context.snapshot.close")}
              </button>
            </figcaption>
            {text.body === "" ? (
              <p className="panel-meta">{t("context.snapshot.emptyDocument")}</p>
            ) : (
              <pre>{text.body}</pre>
            )}
          </figure>
        )}
      </div>
    </section>
  );
}
