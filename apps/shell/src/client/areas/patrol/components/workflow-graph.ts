import type { WorkflowAgentView, WorkflowView } from "../types.ts";
import { bezierPath, type GraphEdge, type GraphGroup, type GraphNode } from "./graph-layout.ts";

export type WorkflowGraphLabels = {
  issueTitle: string;
  issueDetail: string;
  decision(phase: string): string;
  decisionDetail: string;
  reviewerTitle: string;
  fallbackTitle: string;
  deliveryTitle: string;
  deliveryDetail: string;
  contextNone: string;
  rubric(name: string): string;
};

const DEFAULT_LABELS: WorkflowGraphLabels = {
  issueTitle: "Issue",
  issueDetail: "Backlog",
  decision: (phase) => `${phase} decision`,
  decisionDetail: "model",
  reviewerTitle: "Reviewer",
  fallbackTitle: "Fallback reviewer",
  deliveryTitle: "Delivery",
  deliveryDetail: "PR / deploy",
  contextNone: "no context",
  rubric: (name) => name,
};

function recipeLine(agent: WorkflowAgentView): string {
  const base = `${agent.harness}/${agent.model}`;
  return agent.effort ? `${base} (${agent.effort})` : base;
}

function contextLine(agent: WorkflowAgentView, contextNone: string): string {
  return agent.contexts.length > 0 ? agent.contexts.join(", ") : contextNone;
}

function columnY(totalRows: number, row: number, midY: number, nodeH: number, rowGap: number): number {
  const blockH = totalRows * nodeH + Math.max(0, totalRows - 1) * rowGap;
  const startY = midY - blockH / 2 + nodeH / 2;
  return Math.round(startY + row * (nodeH + rowGap) - nodeH / 2);
}

/** Pure deterministic layout of a YAML workflow model (issue -> stages -> delivery). */
export function workflowGraph(
  wf: WorkflowView,
  overrides?: Partial<WorkflowGraphLabels>,
): { nodes: GraphNode[]; edges: GraphEdge[]; groups: GraphGroup[]; width: number; height: number } {
  const labels: WorkflowGraphLabels = { ...DEFAULT_LABELS, ...overrides };
  const nodeW = 196;
  const nodeH = 84;
  const rowGap = 18;
  const colGap = 44;
  const groupPad = 16;
  const topPad = 60;
  const bottomPad = 24;

  const maxRows = Math.max(1, ...wf.stages.map((s) => Math.max(s.candidates.length, s.reviewerFallback ? 2 : 1)));
  const bodyH = maxRows * nodeH + Math.max(0, maxRows - 1) * rowGap;
  const height = topPad + bodyH + bottomPad;
  const midY = topPad + bodyH / 2;
  const centerY = Math.round(midY - nodeH / 2);

  const nodes: GraphNode[] = [
    {
      id: "issue",
      kind: "issue",
      x: 16,
      y: centerY,
      width: nodeW,
      height: nodeH,
      title: labels.issueTitle,
      detail: labels.issueDetail,
      tone: "idle",
      winner: false,
      stepOrder: 0,
    },
  ];
  const rawEdges: Omit<GraphEdge, "d">[] = [];
  const groups: GraphGroup[] = [];

  let cursorX = 16 + nodeW + colGap;
  let previousId = "issue";

  for (const [idx, stage] of wf.stages.entries()) {
    const baseStep = idx * 3 + 1;
    const candCount = stage.candidates.length;
    const candX = cursorX;
    const revX = candCount > 0 ? candX + nodeW + colGap : cursorX;
    const revCount = stage.reviewerFallback ? 2 : 1;
    const decX = revX + nodeW + colGap;

    groups.push({
      phase: stage.phase,
      x: candX - groupPad,
      width: decX + nodeW + groupPad - (candX - groupPad),
      round: labels.rubric(stage.rubric),
    });

    const candidateIds: string[] = [];
    stage.candidates.forEach((cand, candIdx) => {
      const id = `${stage.phase}-${cand.slot}`;
      candidateIds.push(id);
      nodes.push({
        id,
        kind: "candidate",
        x: candX,
        y: columnY(candCount, candIdx, midY, nodeH, rowGap),
        width: nodeW,
        height: nodeH,
        title: `${stage.phase} · ${cand.slot}`,
        detail: cand.agent,
        recipeLine: recipeLine(cand),
        contextLine: contextLine(cand, labels.contextNone),
        phase: stage.phase,
        slot: cand.slot,
        tone: "idle",
        winner: false,
        stepOrder: baseStep,
      });
      rawEdges.push({
        id: `${previousId}->${id}`,
        from: previousId,
        to: id,
        winner: false,
        active: false,
        eliminated: false,
        solid: true,
        dashed: false,
        stepOrder: baseStep,
      });
    });

    const reviewerId = `${stage.phase}-reviewer`;
    nodes.push({
      id: reviewerId,
      kind: "review",
      x: revX,
      y: columnY(revCount, 0, midY, nodeH, rowGap),
      width: nodeW,
      height: nodeH,
      title: labels.reviewerTitle,
      detail: stage.reviewer.agent,
      recipeLine: recipeLine(stage.reviewer),
      contextLine: contextLine(stage.reviewer, labels.contextNone),
      phase: stage.phase,
      tone: "idle",
      winner: false,
      stepOrder: baseStep + 1,
    });

    if (candidateIds.length === 0) {
      rawEdges.push({
        id: `${previousId}->${reviewerId}`,
        from: previousId,
        to: reviewerId,
        winner: false,
        active: false,
        eliminated: false,
        solid: true,
        dashed: false,
        stepOrder: baseStep + 1,
      });
    } else {
      for (const candId of candidateIds) {
        rawEdges.push({
          id: `${candId}->${reviewerId}`,
          from: candId,
          to: reviewerId,
          winner: false,
          active: false,
          eliminated: false,
          solid: true,
          dashed: false,
          stepOrder: baseStep + 1,
        });
      }
    }

    const decisionId = `${stage.phase}-decision`;
    if (stage.reviewerFallback) {
      const fallbackId = `${stage.phase}-reviewer-fallback`;
      nodes.push({
        id: fallbackId,
        kind: "review",
        x: revX,
        y: columnY(revCount, 1, midY, nodeH, rowGap),
        width: nodeW,
        height: nodeH,
        title: labels.fallbackTitle,
        detail: stage.reviewerFallback.agent,
        recipeLine: recipeLine(stage.reviewerFallback),
        contextLine: contextLine(stage.reviewerFallback, labels.contextNone),
        phase: stage.phase,
        tone: "idle",
        winner: false,
        stepOrder: baseStep + 1,
      });
      for (const candId of candidateIds) {
        rawEdges.push({
          id: `${candId}->${fallbackId}`,
          from: candId,
          to: fallbackId,
          winner: false,
          active: false,
          eliminated: false,
          dashed: true,
          stepOrder: baseStep + 1,
        });
      }
      rawEdges.push({
        id: `${fallbackId}->${decisionId}`,
        from: fallbackId,
        to: decisionId,
        winner: false,
        active: false,
        eliminated: false,
        dashed: true,
        stepOrder: baseStep + 2,
      });
    }

    nodes.push({
      id: decisionId,
      kind: "decision",
      x: decX,
      y: centerY,
      width: nodeW,
      height: nodeH,
      title: labels.decision(stage.phase),
      detail: labels.decisionDetail,
      phase: stage.phase,
      tone: "idle",
      winner: false,
      stepOrder: baseStep + 2,
    });

    rawEdges.push({
      id: `${reviewerId}->${decisionId}`,
      from: reviewerId,
      to: decisionId,
      winner: false,
      active: false,
      eliminated: false,
      solid: true,
      dashed: false,
      stepOrder: baseStep + 2,
    });

    previousId = decisionId;
    cursorX = decX + nodeW + colGap;
  }

  nodes.push({
    id: "delivery",
    kind: "delivery",
    x: cursorX,
    y: centerY,
    width: nodeW,
    height: nodeH,
    title: labels.deliveryTitle,
    detail: labels.deliveryDetail,
    tone: "idle",
    winner: false,
    stepOrder: wf.stages.length * 3 + 1,
  });

  rawEdges.push({
    id: `${previousId}->delivery`,
    from: previousId,
    to: "delivery",
    winner: false,
    active: false,
    eliminated: false,
    solid: true,
    dashed: false,
    stepOrder: wf.stages.length * 3 + 1,
  });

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
    width: cursorX + nodeW + 16,
    height,
  };
}
