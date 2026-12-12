import type { ReactNode } from "react";

export function StatCard(props: {
  label: string;
  value: string;
  /** One value, or two fields shown apart instead of glued with a dot. */
  sub?: ReactNode;
  explain?: string;
  badge?: { text: string; tone?: "ok" | "warn" | "error" };
  children?: ReactNode;
}) {
  const toneClass = props.badge?.tone ? ` badge-${props.badge.tone}` : "";
  return (
    <div className="panel">
      <div className="stat-row">
        <span className="stat-label">{props.label}</span>
        {props.explain && (
          <details className="stat-help">
            <summary className="summary-help" aria-label={props.label} title={props.explain}>
              ?
            </summary>
            <p className="stat-help-body">{props.explain}</p>
          </details>
        )}
        {props.badge && <span className={`badge${toneClass}`}>{props.badge.text}</span>}
      </div>
      <div className="stat-value num">{props.value}</div>
      {props.sub && <div className="stat-sub num">{props.sub}</div>}
      {props.children && <div className="stat-extra">{props.children}</div>}
    </div>
  );
}
