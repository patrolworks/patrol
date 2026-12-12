/** The shared locale core: no React, no dependency. Every screen imports this copy. */

export const LOCALES = ["en", "pt-BR"] as const;
export type Locale = (typeof LOCALES)[number];
export const LOCALE_KEY = "patrol-locale";

const isLocale = (value: string | null | undefined): value is Locale => value === "en" || value === "pt-BR";

/** A saved preference, then the browser by language and base language, then `en`. */
export function resolveLocale(saved: string | null, preferred: readonly string[]): Locale {
  if (isLocale(saved)) return saved;
  for (const tag of preferred ?? []) {
    const language = String(tag).toLowerCase();
    if (language === "pt" || language.startsWith("pt-")) return "pt-BR";
    if (language === "en" || language.startsWith("en-")) return "en";
  }
  return "en";
}

/** Never throws: a blocked storage is the same as no preference. */
export function readSavedLocale(): string | null {
  try {
    return globalThis.localStorage?.getItem(LOCALE_KEY) ?? null;
  } catch {
    return null;
  }
}

/** Never throws; also keeps the document's `lang` in step. */
export function saveLocale(locale: Locale): void {
  try {
    globalThis.localStorage?.setItem(LOCALE_KEY, locale);
  } catch {
    // The choice still holds for this session.
  }
  try {
    globalThis.document?.documentElement?.setAttribute("lang", locale);
  } catch {
    // No document (a test or the server): nothing to update.
  }
}

/** `{count} cards` with Intl.PluralRules; `zero` is the plural unless the message gives one. */
export type Message = string | { zero?: string; one?: string; other: string };

export function translate(locale: Locale, message: Message, params: Record<string, string | number> = {}): string {
  let form: string;
  if (typeof message === "string") form = message;
  else if (params.count === 0) form = message.zero ?? message.other;
  else {
    const count = typeof params.count === "number" ? params.count : 0;
    form = new Intl.PluralRules(locale).select(count) === "one" ? (message.one ?? message.other) : message.other;
  }
  return form.replace(/\{(\w+)\}/g, (whole, key: string) => (key in params ? String(params[key]) : whole));
}

const asDate = (value: Date | string): Date => (value instanceof Date ? value : new Date(value));
/** A no-break space is a typographic detail of Intl, not a value: the screens get plain spaces. */
const clean = (value: string) => value.replace(/\u00a0/g, " ");

export function formatters(locale: Locale) {
  const dateFormat = new Intl.DateTimeFormat(locale, { dateStyle: "medium" });
  const dateTimeFormat = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" });
  const usdFormat = new Intl.NumberFormat(locale, { style: "currency", currency: "USD" });
  const relativeFormat = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
  return {
    date(value: Date | string): string {
      return clean(dateFormat.format(asDate(value)));
    },
    dateTime(value: Date | string): string {
      return clean(dateTimeFormat.format(asDate(value)));
    },
    number(value: number, digits = 0): string {
      return clean(
        new Intl.NumberFormat(locale, { minimumFractionDigits: digits, maximumFractionDigits: digits }).format(value),
      );
    },
    usd(value: number): string {
      return clean(usdFormat.format(value));
    },
    relative(from: Date | string, now: Date = new Date()): string {
      const seconds = Math.round((asDate(from).getTime() - now.getTime()) / 1000);
      const size = Math.abs(seconds);
      const [divisor, unit] =
        size >= 31_536_000
          ? [31_536_000, "year"]
          : size >= 2_592_000
            ? [2_592_000, "month"]
            : size >= 86_400
              ? [86_400, "day"]
              : size >= 3_600
                ? [3_600, "hour"]
                : size >= 60
                  ? [60, "minute"]
                  : [1, "second"];
      return clean(relativeFormat.format(Math.round(seconds / divisor), unit as Intl.RelativeTimeFormatUnit));
    },
  };
}
