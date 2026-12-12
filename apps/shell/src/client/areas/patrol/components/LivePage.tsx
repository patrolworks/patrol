import { useEffect, useRef, useState } from "react";
import { type LiveExecution, openLiveStream } from "../api.ts";
import { type FormattedEvent, type Line, summarizeEvents } from "../events.ts";
import { stateTone } from "../format.ts";
import { type Key, useLabels, useT } from "../i18n/index.tsx";

const EVENT_KIND_KEYS: Record<string, Key> = {
  response: "patrol.events.response",
  tool: "patrol.events.tool",
  error: "patrol.events.error",
  end: "patrol.events.end",
};

export function LivePage({ onOpenCard }: { onOpenCard(cardId: string): void }) {
  const { t, locale } = useT();
  const { formatTokens, stageLabel, stateLabel } = useLabels();
  const [executions, setExecutions] = useState<LiveExecution[]>([]);
  const [lines, setLines] = useState<Line[]>([]);
  const [selectedExec, setSelectedExec] = useState<string>("all");
  const [paused, setPaused] = useState(false);
  const [status, setStatus] = useState<"connecting" | "live" | "unavailable">("connecting");
  const feedRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const abort = new AbortController();
    let active = true;

    async function connect() {
      setStatus("connecting");
      try {
        const response = await openLiveStream(abort.signal);
        if (!response.ok || !response.body) throw new Error("stream unavailable");
        setStatus("live");
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let eventName = "message";
        while (active) {
          const next = await reader.read();
          if (next.done) break;
          buffer += decoder.decode(next.value, { stream: true });
          const parts = buffer.split("\n\n");
          buffer = parts.pop() ?? "";
          for (const block of parts) {
            for (const row of block.split("\n")) {
              if (row.startsWith("event: ")) eventName = row.slice(7).trim();
              else if (row.startsWith("data: ")) {
                const raw = row.slice(6);
                if (eventName === "executions") {
                  setExecutions(JSON.parse(raw) as LiveExecution[]);
                  setStatus("live");
                } else if (eventName === "line") {
                  const item = JSON.parse(raw) as Line;
                  setLines((prev) => [...prev.slice(-800), item]);
                } else if (eventName === "unavailable") {
                  setStatus("unavailable");
                }
              }
            }
            eventName = "message";
          }
        }
      } catch {
        if (!abort.signal.aborted && active) setStatus("unavailable");
      }
    }

    void connect();
    return () => {
      active = false;
      abort.abort();
    };
  }, []);

  const filtered = selectedExec === "all" ? lines : lines.filter((line) => line.execution_id === selectedExec);
  const formatted: FormattedEvent[] = summarizeEvents(filtered, locale);

  useEffect(() => {
    if (!paused && formatted.length >= 0 && feedRef.current) {
      feedRef.current.scrollTop = feedRef.current.scrollHeight;
    }
  }, [formatted.length, paused]);

  return (
    <>
      <header className="topbar">
        <h1>{t("patrol.live.title")}</h1>
        <span className="topbar-spacer" />
        <span className={`badge ${status === "live" ? "ok" : status === "unavailable" ? "error" : "warn"}`}>
          {status === "live"
            ? t("patrol.live.connected")
            : status === "unavailable"
              ? t("patrol.live.unavailable")
              : t("patrol.live.connecting")}
        </span>
      </header>

      <main className="main-content">
        <section className="panel">
          <div className="panel-head">
            <span className="panel-id">{"01"}</span>
            <h2>{t("patrol.live.recent")}</h2>
            <button
              type="button"
              className={`scope-chip${selectedExec === "all" ? " active" : ""}`}
              onClick={() => setSelectedExec("all")}
            >
              {t("patrol.live.all", { count: executions.length })}
            </button>
          </div>
          <div className="panel-body">
            {executions.length === 0 ? (
              <div className="empty-state">{t("patrol.live.none")}</div>
            ) : (
              <div className="exec-grid">
                {executions.map((exec) => (
                  <div
                    key={exec.execution_id}
                    className={`exec-card${selectedExec === exec.execution_id ? " selected" : ""}`}
                  >
                    <div className="topbar-group">
                      <button type="button" className="ghost" onClick={() => onOpenCard(exec.card_id)}>
                        <span className="card-id-code">{exec.card_id}</span>
                      </button>
                      <span className="badge">{stageLabel(exec.stage)}</span>
                      <span className={`badge ${stateTone(exec.state)}`}>{stateLabel(exec.state)}</span>
                    </div>
                    <div className="cell-title">
                      {t("patrol.live.execMeta", { slot: exec.slot, harness: exec.harness, model: exec.model })}
                    </div>
                    <div className="cell-sub">
                      {t("patrol.live.tokensCount", { tokens: formatTokens(exec.input_tokens + exec.output_tokens) })}
                    </div>
                    <button
                      type="button"
                      className={selectedExec === exec.execution_id ? "active" : ""}
                      onClick={() => setSelectedExec(exec.execution_id)}
                    >
                      {selectedExec === exec.execution_id ? t("patrol.live.filtering") : t("patrol.live.filter")}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <span className="panel-id">{"02"}</span>
            <h2>{t("patrol.live.stream")}</h2>
            <span className="panel-meta">{t("patrol.live.entries", { count: formatted.length })}</span>
            <button type="button" className={paused ? "active" : ""} onClick={() => setPaused((p) => !p)}>
              {paused ? t("patrol.live.resume") : t("patrol.live.pause")}
            </button>
          </div>
          <div className="panel-body">
            {formatted.length === 0 ? (
              <div className="empty-state">{t("patrol.live.waiting")}</div>
            ) : (
              <div className="event-feed" ref={feedRef}>
                {formatted.map((ev) => (
                  <div key={ev.key} className="event-row">
                    <span className="mono cell-sub">{ev.time}</span>
                    <span className={`badge ${ev.tone}`}>
                      {EVENT_KIND_KEYS[ev.kindLabel] ? t(EVENT_KIND_KEYS[ev.kindLabel] as Key) : ev.kindLabel}
                    </span>
                    <span className="event-detail">{ev.text}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </main>
    </>
  );
}
