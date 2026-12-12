import { formatCompactTokens, MISSING } from "../analytics/format";
import { useT } from "../i18n";

export function TokenBar(props: {
  input: number | null;
  output: number | null;
  cacheRead: number | null;
  cacheWrite: number | null;
  reasoning: number | null;
}) {
  const { t } = useT();
  if (props.input === null && props.output === null) {
    return <span className="stat-sub">{MISSING}</span>;
  }
  const input = props.input ?? 0;
  const cacheRead = Math.min(input, props.cacheRead ?? 0);
  const cacheWrite = Math.min(Math.max(0, input - cacheRead), props.cacheWrite ?? 0);
  const uncached = Math.max(0, input - cacheRead - cacheWrite);
  const output = props.output ?? 0;
  const total = uncached + cacheRead + cacheWrite + output;

  const pct = (v: number) => (total > 0 ? (v / total) * 100 : 0);
  const wRead = pct(cacheRead);
  const wWrite = pct(cacheWrite);
  const wUncached = pct(uncached);
  const wOut = pct(output);

  return (
    <div>
      <svg
        className="token-bar-svg"
        viewBox="0 0 100 8"
        preserveAspectRatio="none"
        role="img"
        aria-label={t("trace.tokens.inputAria", {
          input: formatCompactTokens(input),
          cache: formatCompactTokens(cacheRead),
          output: formatCompactTokens(output),
        })}
      >
        <rect width="100" height="8" fill="var(--sunk)" />
        <rect x="0" width={wRead} height="8" fill="var(--series-1)">
          <title>{t("trace.tokens.cacheRead", { value: formatCompactTokens(cacheRead) })}</title>
        </rect>
        <rect x={wRead} width={wWrite} height="8" fill="var(--series-5)">
          <title>{t("trace.tokens.cacheWrite", { value: formatCompactTokens(cacheWrite) })}</title>
        </rect>
        <rect x={wRead + wWrite} width={wUncached} height="8" fill="var(--series-2)">
          <title>{t("trace.tokens.uncached", { value: formatCompactTokens(uncached) })}</title>
        </rect>
        <rect x={wRead + wWrite + wUncached} width={wOut} height="8" fill="var(--series-3)">
          <title>
            {t("trace.tokens.outputReasoning", {
              reasoning: formatCompactTokens(props.reasoning),
              output: formatCompactTokens(output),
            })}
          </title>
        </rect>
      </svg>
      <div className="legend">
        <span>
          {t("trace.tokens.cacheRead", {
            value: formatCompactTokens(props.cacheRead),
          })}
        </span>
        <span>{t("trace.tokens.noCache", { value: formatCompactTokens(uncached) })}</span>
        <span>{t("trace.tokens.output", { value: formatCompactTokens(props.output) })}</span>
      </div>
    </div>
  );
}
