import { useEffect, useState } from "react";
import { useSession } from "../../../session.tsx";
import { postCard } from "../api.ts";
import { useT } from "../i18n/index.tsx";
import { requestFailed, usePendingRequest } from "./ActionBar.tsx";

export function NewCard({ repos, onCreated }: { repos: string[]; onCreated?(): void }) {
  const session = useSession();
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const [repo, setRepo] = useState("");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [requestId, setRequestId] = useState<number | null>(null);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const result = usePendingRequest(requestId);
  const handled = result?.handledAt != null;
  const failed = handled && requestFailed(result?.outcome ?? null);
  const waiting = sending || (requestId !== null && !handled);
  const first = repos[0] ?? "";

  // The repositories arrive with the cards, after the first render.
  useEffect(() => {
    setRepo((current) => current || first);
  }, [first]);

  // The form stays, filled in, until the bridge answers: only a success clears and closes it.
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs once when the request is handled, not on each new callback
  useEffect(() => {
    if (!handled || failed) return;
    setOpen(false);
    setTitle("");
    setBody("");
    onCreated?.();
  }, [handled, failed]);

  if (session?.role !== "operator") return null;

  async function submit() {
    if (sending) return;
    setError("");
    setSending(true);
    try {
      setRequestId(await postCard(repo, title, body));
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setSending(false);
    }
  }

  return (
    <section className="new-card" aria-label={t("patrol.newCard.label")}>
      <button
        type="button"
        className={open ? undefined : "primary"}
        onClick={() => setOpen(!open)}
        aria-expanded={open}
      >
        {t("patrol.newCard.open")}
      </button>
      {open && (
        <form
          className="new-card-form"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <label>
            <span>{t("patrol.newCard.repoLabel")}</span>
            <input
              list="new-card-repos"
              value={repo}
              onChange={(event) => setRepo(event.target.value)}
              disabled={waiting}
              placeholder={t("patrol.newCard.repo")}
            />
          </label>
          <datalist id="new-card-repos">
            {repos.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
          <label>
            <span>{t("patrol.newCard.titleLabel")}</span>
            <input value={title} onChange={(event) => setTitle(event.target.value)} disabled={waiting} />
          </label>
          <label>
            <span>{t("patrol.newCard.bodyLabel")}</span>
            <textarea value={body} onChange={(event) => setBody(event.target.value)} rows={6} disabled={waiting} />
          </label>
          <div>
            <button type="submit" className="primary" disabled={waiting || !repo || !title.trim()}>
              {t("patrol.newCard.create")}
            </button>
          </div>
        </form>
      )}
      {error && (
        <div className="callout error" role="alert">
          {t("patrol.newCard.failed")} <span className="cell-sub">{error}</span>
        </div>
      )}
      {failed && (
        <div className="callout error" role="alert">
          {t("patrol.newCard.refused")} <span className="cell-sub">{result?.outcome}</span>
        </div>
      )}
      {waiting && (
        <p className="panel-meta" role="status" title={requestId === null ? undefined : `#${requestId}`}>
          {t("patrol.newCard.creating")}
        </p>
      )}
    </section>
  );
}
