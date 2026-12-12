import { useLabels, useT } from "../i18n/index.tsx";
import { type Inline, parseProposalBody } from "../proposal-body.ts";
import type { ProposalDecision, ProposalView } from "../types.ts";
import { DecideActions } from "./DecideActions.tsx";

function decisionMeta(decision: ProposalDecision): {
  key:
    | "patrol.improvePage.decisionPending"
    | "patrol.improvePage.decisionStarted"
    | "patrol.improvePage.decisionDiscarded";
  tone: string;
} {
  switch (decision) {
    case "started":
      return { key: "patrol.improvePage.decisionStarted", tone: "ok" };
    case "discarded":
      return { key: "patrol.improvePage.decisionDiscarded", tone: "neutral" };
    default:
      return { key: "patrol.improvePage.decisionPending", tone: "warn" };
  }
}

function safeIssueUrl(url: string | null): string | null {
  if (!url) return null;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

function inlineSignature(segments: readonly Inline[]): string {
  return segments.map((s) => (s.kind === "link" ? `[${s.text}](${s.href})` : s.text)).join("");
}

function withKeys<T>(items: readonly T[], signature: (item: T) => string): { key: string; value: T }[] {
  const seen = new Map<string, number>();
  return items.map((value) => {
    const base = signature(value);
    const count = (seen.get(base) ?? 0) + 1;
    seen.set(base, count);
    return { key: `${base}#${count}`, value };
  });
}

function InlineRun({ segments }: { segments: readonly Inline[] }) {
  return (
    <>
      {withKeys(segments, (s) => (s.kind === "link" ? `link:${s.href}:${s.text}` : `text:${s.text}`)).map(
        ({ key, value: segment }) =>
          segment.kind === "link" ? (
            <a key={key} href={segment.href} target="_blank" rel="noreferrer" className="ext-link">
              {segment.text}
            </a>
          ) : (
            <span key={key}>{segment.text}</span>
          ),
      )}
    </>
  );
}

export function ProposalDetail({
  proposal,
  onOpenCard,
  onDecided,
}: {
  proposal: ProposalView;
  onOpenCard(cardId: string): void;
  onDecided?: () => void;
}) {
  const { t } = useT();
  const { formatEpoch } = useLabels();
  const meta = decisionMeta(proposal.decision);
  const issueHref = safeIssueUrl(proposal.issueUrl);
  const sections = parseProposalBody(proposal.body);

  return (
    <article className="panel">
      <div className="panel-head">
        <span className="card-id-code">{proposal.card}</span>
        <h2>{proposal.title}</h2>
        <span className={`badge ${meta.tone}`}>{t(meta.key)}</span>
      </div>
      <div className="panel-body">
        <div className="chip-row">
          <span className="cell-sub">{proposal.repo}</span>
          <span className="cell-sub mono">
            {t("patrol.improvePage.updatedAt", { time: formatEpoch(proposal.updatedAt) })}
          </span>
          {proposal.decision === "started" && (
            <button type="button" className="ghost" onClick={() => onOpenCard(proposal.card)}>
              {t("patrol.improvePage.openCard", { card: proposal.card })}
            </button>
          )}
          {issueHref && (
            <a href={issueHref} target="_blank" rel="noreferrer" className="ext-link">
              {t("patrol.improvePage.openIssue")}
            </a>
          )}
        </div>

        {proposal.decision === "discarded" && proposal.decidedReason && (
          <div className="callout">
            <strong>{t("patrol.improvePage.discardReason")}:</strong> {proposal.decidedReason}
          </div>
        )}

        <DecideActions key={proposal.card} proposal={proposal} onDecided={() => onDecided?.()} />

        <div className="proposal-body">
          {withKeys(sections, (section) => section.title).map(({ key: sectionKey, value: section }) => (
            <section key={sectionKey} className="proposal-section">
              {section.title && <h3>{section.title}</h3>}
              {withKeys(section.blocks, (block) =>
                block.kind === "list"
                  ? `list:${block.items.map(inlineSignature).join("|")}`
                  : `p:${inlineSignature(block.inline)}`,
              ).map(({ key: blockKey, value: block }) => {
                if (block.kind === "list") {
                  return (
                    <ul key={blockKey}>
                      {withKeys(block.items, inlineSignature).map(({ key: itemKey, value: item }) => (
                        <li key={itemKey}>
                          <InlineRun segments={item} />
                        </li>
                      ))}
                    </ul>
                  );
                }
                return (
                  <p key={blockKey}>
                    <InlineRun segments={block.inline} />
                  </p>
                );
              })}
            </section>
          ))}
        </div>
      </div>
    </article>
  );
}
