import { formatters, type Locale } from "../../../../../../../design/i18n.ts";
import type { IntegerValue } from "../api/types";

let locale: Locale = "en";

/** The provider keeps the module's locale in step, so every table, chart and date follows the screen. */
export function setFormatLocale(next: Locale): void {
  locale = next;
}

/** A value that is not there: one dash everywhere, and the reason is the tooltip of the cell that shows it. */
export const MISSING = "\u2014";

const intFormat = () => new Intl.NumberFormat(locale, { maximumFractionDigits: 0 });
const compactFormat = () =>
  new Intl.NumberFormat(locale, {
    notation: "compact",
    maximumFractionDigits: 1,
  });
/** Money with two decimals, and four when the amount is under one cent: a fraction of a cent is not zero. */
const usd = (value: number) =>
  new Intl.NumberFormat(locale, {
    style: "currency",
    currency: "USD",
    // Under one cent the fourth decimal is the point of the number: it is shown, not rounded away.
    minimumFractionDigits: value !== 0 && Math.abs(value) < 0.01 ? 4 : 2,
    maximumFractionDigits: value !== 0 && Math.abs(value) < 0.01 ? 4 : 2,
  });

/** One decimal place in the screen's own notation: `7,3` in Portuguese, `7.3` in English. */
export function formatDecimal(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return MISSING;
  return clean(
    new Intl.NumberFormat(locale, { minimumFractionDigits: digits, maximumFractionDigits: digits }).format(value),
  );
}
const percentFormat = () =>
  new Intl.NumberFormat(locale, {
    style: "percent",
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  });
const scoreFormat = () =>
  new Intl.NumberFormat(locale, {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });

const clean = (value: string) => value.replace(/\u00a0/g, " ");

export function toNumber(value: IntegerValue | undefined): number | null {
  if (value === null || value === undefined || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

export function formatInt(value: IntegerValue | undefined): string {
  const n = toNumber(value);
  if (n === null) return MISSING;
  return clean(intFormat().format(n));
}

export function formatCompactTokens(value: IntegerValue | undefined): string {
  const n = toNumber(value);
  if (n === null) return MISSING;
  return clean(compactFormat().format(n));
}

export function formatUsd(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return MISSING;
  }
  return clean(usd(value).format(value));
}

export function formatPercent(ratio: number | null | undefined): string {
  if (ratio === null || ratio === undefined || !Number.isFinite(ratio)) {
    return MISSING;
  }
  return clean(percentFormat().format(ratio));
}

export function formatScore(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return MISSING;
  }
  return clean(scoreFormat().format(value));
}

/**
 * A duration the telemetry did not measure is not zero: a tool with calls and no timing answers nothing, and the table
 * says so with the same dash as any other absent value.
 */
export function measuredDuration(ms: number | null | undefined): number | null {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms === 0) return null;
  return ms;
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) {
    return MISSING;
  }
  const n = (digits: number, value: number) =>
    clean(
      new Intl.NumberFormat(locale, {
        minimumFractionDigits: digits,
        maximumFractionDigits: digits,
      }).format(value),
    );
  if (ms < 1000) return `${n(0, Math.round(ms))} ms`;
  const s = ms / 1000;
  if (s < 60) return `${n(1, s)} s`;
  const m = Math.floor(s / 60);
  const rem = Math.round(s % 60);
  return `${m}m ${rem}s`;
}

export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return MISSING;
  return clean(formatters(locale).dateTime(d));
}

export function groupLabel(
  key: Record<string, string | null>,
  fallback = locale === "pt-BR" ? "todos" : "all",
): string {
  const entries = Object.entries(key);
  if (entries.length === 0) return fallback;
  return entries.map(([, val]) => val ?? MISSING).join(" · ");
}
