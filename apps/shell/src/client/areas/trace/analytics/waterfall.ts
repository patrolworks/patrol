import type { SessionEvaluation, SessionLog, SessionSpan } from "../api/types";

export type WaterfallNode = {
  span: SessionSpan;
  depth: number;
  startOffsetMs: number;
  durationMs: number;
  leftPct: number;
  widthPct: number;
  evaluations: SessionEvaluation[];
  logs: SessionLog[];
  selections: { winnerSlot: string; tieRule: string; attempt: string }[];
};

export type WaterfallTimeline = {
  minStartMs: number;
  totalDurationMs: number;
  nodes: WaterfallNode[];
  orphanLogs: SessionLog[];
  orphanEvaluations: SessionEvaluation[];
};

function selectionEvents(span: SessionSpan) {
  return span.events
    .filter((ev) => ev.name === "patrol.selection")
    .map((ev) => ({
      winnerSlot: String(ev.attributes["patrol.selection.winner_slot"] ?? ""),
      tieRule: String(ev.attributes["patrol.selection.tie_rule"] ?? ""),
      attempt: String(ev.attributes["patrol.attempt"] ?? ""),
    }));
}

/** Builds a depth-first span tree with normalized percentages, attached logs/evaluations and selection events. */
export function buildWaterfall(
  spans: readonly SessionSpan[],
  logs: readonly SessionLog[],
  evaluations: readonly SessionEvaluation[],
): WaterfallTimeline {
  if (spans.length === 0) {
    return {
      minStartMs: 0,
      totalDurationMs: 0,
      nodes: [],
      orphanLogs: [...logs],
      orphanEvaluations: [...evaluations],
    };
  }

  const starts = spans.map((s) => Date.parse(s.startedAt));
  const ends = spans.map((s) => Date.parse(s.endedAt));
  const minStartMs = Math.min(...starts);
  const maxEndMs = Math.max(...ends);
  const totalDurationMs = Math.max(1, maxEndMs - minStartMs);

  const byKey = new Map<string, SessionSpan>();
  const children = new Map<string, SessionSpan[]>();
  const roots: SessionSpan[] = [];
  const keyOf = (traceId: string, spanId: string) => `${traceId}:${spanId}`;

  for (const s of spans) {
    byKey.set(keyOf(s.traceId, s.spanId), s);
  }

  const ordered = [...spans].sort((a, b) => {
    const dt = Date.parse(a.startedAt) - Date.parse(b.startedAt);
    return dt !== 0 ? dt : a.spanId.localeCompare(b.spanId);
  });

  for (const s of ordered) {
    const parentKey = s.parentSpanId ? keyOf(s.traceId, s.parentSpanId) : null;
    if (parentKey && byKey.has(parentKey)) {
      const list = children.get(parentKey) ?? [];
      list.push(s);
      children.set(parentKey, list);
    } else {
      roots.push(s);
    }
  }

  const spanIdsPresent = new Set(spans.map((s) => s.spanId));
  const logsBySpan = new Map<string, SessionLog[]>();
  const orphanLogs: SessionLog[] = [];
  for (const l of logs) {
    if (l.spanId && spanIdsPresent.has(l.spanId)) {
      const list = logsBySpan.get(l.spanId) ?? [];
      list.push(l);
      logsBySpan.set(l.spanId, list);
    } else {
      orphanLogs.push(l);
    }
  }

  const evalsBySpan = new Map<string, SessionEvaluation[]>();
  const orphanEvaluations: SessionEvaluation[] = [];
  for (const e of evaluations) {
    if (e.spanId && spanIdsPresent.has(e.spanId)) {
      const list = evalsBySpan.get(e.spanId) ?? [];
      list.push(e);
      evalsBySpan.set(e.spanId, list);
    } else {
      orphanEvaluations.push(e);
    }
  }

  const nodes: WaterfallNode[] = [];
  const visited = new Set<string>();

  function visit(span: SessionSpan, depth: number) {
    const k = keyOf(span.traceId, span.spanId);
    if (visited.has(k)) return;
    visited.add(k);
    const startMs = Date.parse(span.startedAt);
    const endMs = Math.max(startMs, Date.parse(span.endedAt));
    const durationMs = endMs - startMs;
    const startOffsetMs = Math.max(0, startMs - minStartMs);
    const leftPct = (startOffsetMs / totalDurationMs) * 100;
    const widthPct = Math.max(1.5, (durationMs / totalDurationMs) * 100);
    nodes.push({
      span,
      depth,
      startOffsetMs,
      durationMs,
      leftPct: Math.min(98.5, leftPct),
      widthPct: Math.min(100 - Math.min(98.5, leftPct), widthPct),
      evaluations: evalsBySpan.get(span.spanId) ?? [],
      logs: logsBySpan.get(span.spanId) ?? [],
      selections: selectionEvents(span),
    });
    for (const child of children.get(k) ?? []) {
      visit(child, depth + 1);
    }
  }

  for (const root of roots) visit(root, 0);

  return {
    minStartMs,
    totalDurationMs,
    nodes,
    orphanLogs,
    orphanEvaluations,
  };
}
