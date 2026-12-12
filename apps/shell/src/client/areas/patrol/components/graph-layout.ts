import { shortProfile } from "../compare.ts";
import type { CardView, Round } from "../types.ts";

export type GraphDepth = "compact" | "recipe";
export type GraphTone = "winner" | "active" | "eliminated" | "idle" | "dimmed";
export type GraphKind = "issue" | "candidate" | "review" | "decision" | "delivery" | "deploy";

export type GraphNode = {
  id: string;
  kind: GraphKind;
  x: number;
  y: number;
  width: number;
  height: number;
  title: string;
  detail: string;
  meta?: string;
  metrics?: string;
  recipeLine?: string;
  contextLine?: string;
  scoreBadge?: string;
  phase?: string;
  slot?: string;
  tone: GraphTone;
  winner?: boolean;
  stepOrder: number;
  description?: string;
};

export type GraphEdge = {
  id: string;
  from: string;
  to: string;
  winner: boolean;
  active: boolean;
  eliminated: boolean;
  dashed?: boolean;
  solid?: boolean;
  stepOrder: number;
  d: string;
};

export type GraphGroup = {
  phase: string;
  x: number;
  width: number;
  round: string;
};

export const ACTIVE_STATES = new Set([
  "intent",
  "creating",
  "provisioning",
  "running",
  "collecting",
  "reviewing",
  "open",
  "requested",
]);

export function truncateLabel(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

export function bezierPath(from: GraphNode, to: GraphNode): string {
  const x1 = from.x + from.width;
  const y1 = from.y + from.height / 2;
  const x2 = to.x;
  const y2 = to.y + to.height / 2;
  const dx = Math.max(24, (x2 - x1) * 0.45);
  return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
}

export type GraphLabels = {
  state(value: string): string;
  winner: string;
  eliminated: string;
  absent: string;
  checks(value: string): string;
  pending: string;
  noDecision: string;
  memoryOn: string;
  memoryOff: string;
  contextNone: string;
  contextTag: string;
  noInfo: string;
  decision(phase: string): string;
  review(slot: string): string;
  delivery: string;
  findings(count: number): string;
  localBranch: string;
  prLabel(number: number): string;
  deploy: string;
  metrics(tokens: number, seconds: number | null): string;
};

const DEFAULT_LABELS: GraphLabels = {
  state: (value) => value,
  winner: "winner",
  eliminated: "eliminated",
  absent: "did not happen",
  checks: (value) => `checks: ${value}`,
  pending: "waiting",
  noDecision: "no decision",
  memoryOn: "memory",
  memoryOff: "no mem.",
  contextNone: "no context",
  contextTag: "context —",
  noInfo: "no information",
  decision: (phase) => `${phase} decision`,
  review: (slot) => `${slot} review`,
  delivery: "Delivery",
  findings: (count) => `${count} finding(s)`,
  localBranch: "Local branch",
  prLabel: (number) => `PR #${number}`,
  deploy: "Deploy",
  metrics: (tokens, seconds) => `${tokens} tok · ${seconds == null ? "—" : `${seconds}s`}`,
};

export function layout(
  view: CardView,
  depth: GraphDepth = "compact",
  selected?: { phase: string; round: Round } | null,
  labels: GraphLabels = DEFAULT_LABELS,
): { nodes: GraphNode[]; edges: GraphEdge[]; groups: GraphGroup[]; width: number; height: number } {
  const nodeW = depth === "recipe" ? 156 : 134;
  const nodeH = depth === "recipe" ? 98 : 72;
  const rowStep = depth === "recipe" ? 118 : 92;
  const reviewOffset = depth === "recipe" ? 182 : 162;
  const decisionOffset = depth === "recipe" ? 364 : 324;
  const gap = depth === "recipe" ? 44 : 38;
  const maxLanes = Math.max(
    1,
    ...view.stages.map((stage) => {
      const round = selected?.phase === stage.phase ? selected.round : stage.rounds.at(-1);
      return round?.candidates.length ?? 0;
    }),
  );
  const midY = 64 + ((maxLanes - 1) * rowStep) / 2;
  const height = 64 + (maxLanes - 1) * rowStep + nodeH + 20;

  const nodes: GraphNode[] = [
    {
      id: "issue",
      kind: "issue",
      x: 0,
      y: midY,
      width: nodeW,
      height: nodeH,
      title: view.summary.card,
      detail: labels.state(view.summary.state),
      ...(depth === "recipe" ? { meta: truncateLabel(view.summary.repo, 22) } : {}),
      tone: view.summary.state === "done" ? "winner" : ACTIVE_STATES.has(view.summary.state) ? "active" : "idle",
      winner: view.summary.state === "done",
      stepOrder: 0,
    },
  ];
  const rawEdges: Omit<GraphEdge, "d">[] = [];
  const groups: GraphGroup[] = [];
  let previous = "issue";
  let cursorX = nodeW + gap;

  for (const [index, stage] of view.stages.entries()) {
    const x = cursorX;
    const round = selected?.phase === stage.phase ? selected.round : stage.rounds.at(-1);
    const decision = `${stage.phase}-decision`;
    const baseStep = index * 3;
    const hasWinner = round?.verdict.winner != null;
    const groupWidth = (round?.candidates.length ? decisionOffset : 0) + nodeW + 24;
    groups.push({
      phase: stage.phase,
      x: x - 12,
      width: groupWidth,
      round: round ? `g${round.generation} / a${round.attempt}` : labels.pending,
    });

    if (!round?.candidates.length) {
      nodes.push({
        id: decision,
        kind: "decision",
        x,
        y: midY,
        width: nodeW,
        height: nodeH,
        title: stage.phase,
        detail: labels.absent,
        phase: stage.phase,
        tone: "idle",
        stepOrder: baseStep + 1,
      });
      rawEdges.push({
        id: `${previous}->${decision}`,
        from: previous,
        to: decision,
        winner: false,
        active: false,
        eliminated: false,
        stepOrder: baseStep + 1,
      });
    } else {
      const winnerCandidate = hasWinner ? round.candidates.find((c) => c.winner) : undefined;
      nodes.push({
        id: decision,
        kind: "decision",
        x: x + decisionOffset,
        y: midY,
        width: nodeW,
        height: nodeH,
        title: labels.decision(stage.phase),
        detail: round.verdict.winner ?? labels.noDecision,
        ...(winnerCandidate?.total == null ? {} : { scoreBadge: String(winnerCandidate.total).replace(".", ",") }),
        ...(depth === "recipe" ? { meta: truncateLabel(round.verdict.text, 22) } : {}),
        phase: stage.phase,
        tone: hasWinner ? "winner" : round.verdict.kind === "none" ? "eliminated" : "idle",
        winner: hasWinner,
        stepOrder: baseStep + 3,
      });

      round.candidates.forEach((candidate, i) => {
        const id = `${stage.phase}-${candidate.slot}`;
        const review = `${id}-review`;
        const y = midY + (i - (round.candidates.length - 1) / 2) * rowStep;
        const winner = candidate.winner;
        const eliminated = candidate.eligible === false;
        const runActive = !winner && !eliminated && ACTIVE_STATES.has(candidate.run.state);
        const reviewActive =
          !winner && !eliminated && candidate.review != null && ACTIVE_STATES.has(candidate.review.state);

        const candTone: GraphTone = winner
          ? "winner"
          : eliminated
            ? "eliminated"
            : runActive
              ? "active"
              : hasWinner
                ? "dimmed"
                : "idle";
        const reviewTone: GraphTone = winner
          ? "winner"
          : eliminated
            ? "eliminated"
            : reviewActive
              ? "active"
              : hasWinner
                ? "dimmed"
                : "idle";

        const memoryTag =
          candidate.run.memoryUsed === true
            ? labels.memoryOn
            : candidate.run.memoryUsed === false
              ? labels.memoryOff
              : "—";
        const kinds = new Set((candidate.run.inputs ?? []).map((input) => input.kind));
        const contextNames = [
          kinds.has("context") || kinds.has("codebase") ? "codebase" : "",
          kinds.has("repo") ? "repo" : "",
        ].filter(Boolean);
        const contextTag =
          contextNames.length > 0
            ? contextNames.join("+")
            : candidate.run.contextUsed === false
              ? labels.contextNone
              : labels.contextTag;
        const recipeLine =
          depth === "recipe" ? truncateLabel(`${shortProfile(candidate.run.profile)} / ${contextTag}`, 23) : undefined;

        nodes.push({
          id,
          kind: "candidate",
          x,
          y,
          width: nodeW,
          height: nodeH,
          title: `${stage.phase} · ${candidate.slot}`,
          detail: winner ? labels.winner : eliminated ? labels.eliminated : labels.state(candidate.run.state),
          ...(depth === "recipe"
            ? { meta: truncateLabel(`${candidate.run.harness} / ${candidate.run.model}`, 22) }
            : {}),
          ...(recipeLine === undefined ? {} : { recipeLine }),
          ...(depth === "recipe" ? { metrics: labels.metrics(candidate.run.tokens, candidate.run.seconds) } : {}),
          ...(depth === "compact" && candidate.run.contextUsed !== undefined ? { contextLine: contextTag } : {}),
          ...(candidate.total != null && round.verdict.kind !== "pending"
            ? { scoreBadge: String(candidate.total).replace(".", ",") }
            : {}),
          phase: stage.phase,
          slot: candidate.slot,
          tone: candTone,
          winner,
          stepOrder: baseStep + 1,
          description: `${candidate.run.harness} / ${candidate.run.model} | ${contextTag} | ${memoryTag} | ${candidate.run.seconds ?? labels.noInfo} s | ${candidate.run.tokens} tokens`,
        });

        nodes.push({
          id: review,
          kind: "review",
          x: x + reviewOffset,
          y,
          width: nodeW,
          height: nodeH,
          title: labels.review(candidate.slot),
          detail: candidate.review ? labels.state(candidate.review.state) : labels.absent,
          ...(depth === "recipe" && candidate.review
            ? { meta: truncateLabel(`${candidate.review.harness} / ${candidate.review.model}`, 22) }
            : {}),
          ...(depth === "recipe" && candidate.review
            ? { recipeLine: labels.findings(candidate.review.findings.length) }
            : {}),
          ...(depth === "recipe" && candidate.review
            ? { metrics: labels.metrics(candidate.review.tokens, candidate.review.seconds) }
            : {}),
          phase: stage.phase,
          slot: candidate.slot,
          tone: reviewTone,
          winner,
          stepOrder: baseStep + 2,
          ...(candidate.review
            ? {
                description: `${candidate.review.harness} / ${candidate.review.model} | ${candidate.review.seconds ?? labels.noInfo} s | ${candidate.review.tokens} tokens`,
              }
            : {}),
        });

        rawEdges.push(
          {
            id: `${previous}->${id}`,
            from: previous,
            to: id,
            winner,
            active: runActive,
            eliminated,
            stepOrder: baseStep + 1,
          },
          {
            id: `${id}->${review}`,
            from: id,
            to: review,
            winner,
            active: runActive || reviewActive,
            eliminated,
            stepOrder: baseStep + 2,
          },
          {
            id: `${review}->${decision}`,
            from: review,
            to: decision,
            winner,
            active: reviewActive,
            eliminated,
            stepOrder: baseStep + 3,
          },
        );
      });
    }
    previous = decision;
    cursorX = x + (round?.candidates.length ? decisionOffset : 0) + nodeW + gap;
  }

  const prX = cursorX;
  const deployX = prX + nodeW + 44;
  const buildStage = view.stages.find((stage) => stage.phase === "Build");
  const buildWinner = (selected?.phase === "Build" ? selected.round : buildStage?.rounds.at(-1))?.verdict.winner;
  const delivered = Boolean(view.pr && buildWinner);
  const prMerged = view.pr?.status === "merged";
  const prActive = view.pr?.status === "open";
  const deployOk = view.deploy.status === "ok";
  const deployActive = view.deploy.status === "requested" || view.deploy.status === "confirm";
  const deployFailed = view.deploy.status === "failed";

  nodes.push({
    id: "pr",
    kind: "delivery",
    x: prX,
    y: midY,
    width: nodeW,
    height: nodeH,
    title: view.pr?.branch ? labels.localBranch : view.pr ? labels.prLabel(view.pr.number) : labels.delivery,
    detail: view.pr ? labels.state(view.pr.status) : labels.absent,
    ...(depth === "recipe" && view.pr?.checks ? { meta: labels.checks(view.pr.checks) } : {}),
    tone: prMerged ? "winner" : prActive ? "active" : view.pr?.status === "cancelled" ? "eliminated" : "idle",
    winner: prMerged,
    stepOrder: 10,
  });

  nodes.push({
    id: "deploy",
    kind: "deploy",
    x: deployX,
    y: midY,
    width: nodeW,
    height: nodeH,
    title: labels.deploy,
    detail: labels.state(view.deploy.status),
    tone: deployOk ? "winner" : deployActive ? "active" : deployFailed ? "eliminated" : "idle",
    winner: deployOk,
    stepOrder: 11,
  });

  rawEdges.push(
    {
      id: `${previous}->pr`,
      from: previous,
      to: "pr",
      winner: delivered,
      active: prActive,
      eliminated: view.pr?.status === "cancelled",
      stepOrder: 10,
    },
    {
      id: "pr->deploy",
      from: "pr",
      to: "deploy",
      winner: delivered && deployOk,
      active: deployActive,
      eliminated: deployFailed,
      stepOrder: 11,
    },
  );

  const byId = new Map(nodes.map((node) => [node.id, node]));
  const edges: GraphEdge[] = [];
  for (const edge of rawEdges) {
    const fromNode = byId.get(edge.from);
    const toNode = byId.get(edge.to);
    if (!fromNode || !toNode) continue;
    edges.push({ ...edge, d: bezierPath(fromNode, toNode) });
  }

  return {
    nodes,
    edges,
    groups,
    width: deployX + nodeW + 16,
    height,
  };
}
