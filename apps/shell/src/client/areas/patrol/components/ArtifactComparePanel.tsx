import { useEffect, useMemo, useRef, useState } from "react";
import { fetchArtifact } from "../api.ts";
import { diffLines } from "../diff.ts";
import { useT } from "../i18n/index.tsx";
import type { Round } from "../types.ts";

const COMPARABLE = new Set(["spec", "plan", "build-report", "patch"]);

function availableKinds(round: Round): string[] {
  const kinds = new Set<string>();
  for (const c of round.candidates) {
    for (const kind of c.run.artifacts) {
      if (COMPARABLE.has(kind)) kinds.add(kind);
    }
  }
  return [...kinds];
}

export function ArtifactComparePanel({
  round,
  initialLeftSlot,
  initialRequestKey,
  onClose,
}: {
  round: Round;
  initialLeftSlot?: string;
  initialRequestKey?: number;
  onClose(): void;
}) {
  const { t } = useT();
  const slots = useMemo(() => round.candidates.map((c) => c.slot), [round]);
  const kinds = useMemo(() => availableKinds(round), [round]);
  const winnerSlot = round.verdict.winner ?? slots[0] ?? "";
  const defaultLeft = initialLeftSlot && slots.includes(initialLeftSlot) ? initialLeftSlot : (slots[0] ?? "");
  const defaultRight =
    slots.find((s) => s !== defaultLeft && s === winnerSlot) ?? slots.find((s) => s !== defaultLeft) ?? defaultLeft;

  const [kind, setKind] = useState<string>(kinds[0] ?? "");
  const [leftSlot, setLeftSlot] = useState<string>(defaultLeft);
  const [rightSlot, setRightSlot] = useState<string>(defaultRight);
  const [mode, setMode] = useState<"unified" | "split">("unified");
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");
  const [texts, setTexts] = useState<{ left: string; right: string }>({ left: "", right: "" });
  const [reloadTick, setReloadTick] = useState(0);
  const lastRequestKey = useRef<number | undefined>(initialRequestKey);

  useEffect(() => {
    setKind((prev) => (kinds.includes(prev) ? prev : (kinds[0] ?? "")));
    setLeftSlot((prev) => (slots.includes(prev) ? prev : (slots[0] ?? "")));
    setRightSlot((prev) => {
      if (slots.includes(prev)) return prev;
      return slots.find((s) => s === winnerSlot) ?? slots[1] ?? slots[0] ?? "";
    });
  }, [kinds, slots, winnerSlot]);

  useEffect(() => {
    if (initialRequestKey === undefined || initialRequestKey === lastRequestKey.current) return;
    lastRequestKey.current = initialRequestKey;
    if (!initialLeftSlot || !slots.includes(initialLeftSlot)) return;
    setLeftSlot(initialLeftSlot);
    setRightSlot((prev) => {
      if (slots.includes(prev) && prev !== initialLeftSlot) return prev;
      return (
        slots.find((s) => s !== initialLeftSlot && s === winnerSlot) ??
        slots.find((s) => s !== initialLeftSlot) ??
        initialLeftSlot
      );
    });
  }, [initialLeftSlot, initialRequestKey, slots, winnerSlot]);

  useEffect(() => {
    if (!kind || !leftSlot || !rightSlot || reloadTick < 0) return;
    const leftCand = round.candidates.find((c) => c.slot === leftSlot);
    const rightCand = round.candidates.find((c) => c.slot === rightSlot);
    if (!leftCand || !rightCand) return;

    let cancelled = false;
    const controller = new AbortController();
    setStatus("loading");
    Promise.all([
      leftCand.run.artifacts.includes(kind)
        ? fetchArtifact(leftCand.run.executionId, kind, controller.signal)
        : Promise.resolve(""),
      rightCand.run.artifacts.includes(kind)
        ? fetchArtifact(rightCand.run.executionId, kind, controller.signal)
        : Promise.resolve(""),
    ])
      .then(([left, right]) => {
        if (cancelled || controller.signal.aborted) return;
        setTexts({ left, right });
        setStatus("ready");
      })
      .catch(() => {
        if (!cancelled && !controller.signal.aborted) setStatus("error");
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [kind, leftSlot, rightSlot, round, reloadTick]);

  if (kinds.length === 0 || slots.length < 2) {
    return (
      <div className="compare-panel">
        <div className="compare-head">
          <strong>{t("patrol.compare.title")}</strong>
          <button type="button" className="ghost" onClick={onClose}>
            {t("patrol.common.close")}
          </button>
        </div>
        <div className="empty-state">{t("patrol.compare.needTwo")}</div>
      </div>
    );
  }

  const diff = status === "ready" ? diffLines(texts.left, texts.right) : null;

  return (
    <div className="compare-panel">
      <div className="compare-head">
        <div className="filter-row">
          <strong>{t("patrol.compare.title")}</strong>
          <label className="compare-field">
            <span>{t("patrol.compare.artifact")}</span>
            <select value={kind} onChange={(e) => setKind(e.target.value)}>
              {kinds.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <label className="compare-field">
            <span>{t("patrol.compare.base")}</span>
            <select value={leftSlot} onChange={(e) => setLeftSlot(e.target.value)}>
              {slots.map((slot) => (
                <option key={slot} value={slot}>
                  {t("patrol.compare.candidate", { slot })}
                  {round.verdict.winner === slot ? t("patrol.compare.winnerSuffix") : ""}
                </option>
              ))}
            </select>
          </label>
          <label className="compare-field">
            <span>{t("patrol.compare.target")}</span>
            <select value={rightSlot} onChange={(e) => setRightSlot(e.target.value)}>
              {slots.map((slot) => (
                <option key={slot} value={slot}>
                  {t("patrol.compare.candidate", { slot })}
                  {round.verdict.winner === slot ? t("patrol.compare.winnerSuffix") : ""}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className="filter-row">
          <fieldset className="seg" aria-label={t("patrol.compare.mode")}>
            <button type="button" className={mode === "unified" ? "active" : ""} onClick={() => setMode("unified")}>
              {t("patrol.compare.diff")}
            </button>
            <button type="button" className={mode === "split" ? "active" : ""} onClick={() => setMode("split")}>
              {t("patrol.compare.split")}
            </button>
          </fieldset>
          <button type="button" className="ghost" onClick={onClose}>
            {t("patrol.common.close")}
          </button>
        </div>
      </div>

      {status === "loading" && <div className="skeleton-block" aria-busy="true" />}

      {status === "error" && (
        <div className="callout error">
          <span>{t("patrol.compare.loadFailed")}</span>
          <button type="button" onClick={() => setReloadTick((n) => n + 1)}>
            {t("patrol.compare.retry")}
          </button>
        </div>
      )}

      {status === "ready" && diff && (
        <>
          <div className="diff-stats num">
            <span className="badge ok">
              +{diff.added} {t("patrol.compare.additions")}
            </span>
            <span className="badge error">
              −{diff.removed} {t("patrol.compare.removals")}
            </span>
            <span className="badge neutral">{t("patrol.compare.unchanged", { count: diff.unchanged })}</span>
            {diff.truncated && <span className="badge warn">{t("patrol.compare.truncated")}</span>}
          </div>

          {mode === "split" ? (
            <div className="split-diff-grid">
              <div className="snippet">
                <div className="snippet-head">
                  <span>{t("patrol.compare.candidate", { slot: leftSlot })}</span>
                </div>
                <pre>{texts.left || t("patrol.compare.noContent")}</pre>
              </div>
              <div className="snippet">
                <div className="snippet-head">
                  <span>{t("patrol.compare.candidate", { slot: rightSlot })}</span>
                </div>
                <pre>{texts.right || t("patrol.compare.noContent")}</pre>
              </div>
            </div>
          ) : (
            <div className="diff-scroll">
              <table className="diff-table">
                <tbody>
                  {diff.rows.map((row) => (
                    <tr
                      key={`${row.kind}-${row.leftNo ?? "x"}-${row.rightNo ?? "x"}`}
                      className={row.kind === "add" ? "diff-add" : row.kind === "remove" ? "diff-remove" : "diff-same"}
                    >
                      <td className="diff-ln num">{row.leftNo ?? ""}</td>
                      <td className="diff-ln num">{row.rightNo ?? ""}</td>
                      <td className="diff-sign">{row.kind === "add" ? "+" : row.kind === "remove" ? "−" : " "}</td>
                      <td className="diff-code">{row.text}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
