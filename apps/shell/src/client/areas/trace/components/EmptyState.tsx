export function EmptyState(props: { title: string; detail: string; tone?: "info" | "error" }) {
  if (props.tone === "error") {
    return (
      <div className="panel alert-banner error" role="alert">
        <div className="empty-title">{props.title}</div>
        <div className="stat-sub mt-xs">{props.detail}</div>
      </div>
    );
  }
  return (
    <output className="panel empty-box">
      <div className="empty-title">{props.title}</div>
      <div className="stat-sub mt-xs">{props.detail}</div>
    </output>
  );
}
