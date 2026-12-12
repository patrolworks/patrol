/** Locale provider and formatting helpers for the patrol shell area. */
import { createContext, type ReactNode, useContext, useMemo } from "react";
import {
  formatters,
  type Locale,
  readSavedLocale,
  resolveLocale,
  translate,
} from "../../../../../../../design/i18n.ts";
import { stageKey, stateKey } from "../format.ts";
import { type EnglishText, en } from "./en.ts";
import { ptBR } from "./pt-BR.ts";

export type Key = keyof EnglishText;
export type T = (key: Key, params?: Record<string, string | number>) => string;

const DICTIONARIES: Record<Locale, Record<Key, string>> = { en, "pt-BR": ptBR };

type LocaleContext = {
  t: T;
  locale: Locale;
  format: ReturnType<typeof formatters>;
};

const Context = createContext<LocaleContext | null>(null);

export function I18nProvider({ children, locale: forcedLocale }: { children: ReactNode; locale?: Locale }) {
  const locale =
    forcedLocale ??
    resolveLocale(
      readSavedLocale(),
      typeof navigator !== "undefined" && Array.isArray(navigator.languages) ? navigator.languages : [],
    );
  const value = useMemo(
    () => ({
      locale,
      t: (key: Key, params?: Record<string, string | number>) => translate(locale, DICTIONARIES[locale][key], params),
      format: formatters(locale),
    }),
    [locale],
  );
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useT(): LocaleContext {
  const found = useContext(Context);
  if (!found) throw new Error("useT outside I18nProvider");
  return found;
}

export function useLabels() {
  const { t, format } = useT();
  return {
    format,
    stageLabel: (stage: string) => {
      const key = stageKey(stage);
      return key ? t(key as Key) : stage;
    },
    stateLabel: (state: string) => {
      const key = stateKey(state);
      return key ? t(key as Key) : state;
    },
    formatEpoch: (seconds: number | null) => (seconds == null ? "—" : format.dateTime(new Date(seconds * 1000))),
    formatUsd: (value: number | null) => (value == null ? "—" : format.usd(value)),
    formatTokens: (value: number) => format.number(value),
    formatDuration: (seconds: number | null) => (seconds == null ? "—" : `${format.number(seconds)}s`),
  };
}

export function apiError(error: { code?: string; message: string }, t: T): string {
  const key = error.code ? (`patrol.errors.${error.code}` as Key) : null;
  return key && key in en ? t(key) : error.message;
}
