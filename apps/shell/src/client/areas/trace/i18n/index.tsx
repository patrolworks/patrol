/** The console's locale: the shared core, two dictionaries, and one hook every screen uses. */
import { createContext, type ReactNode, useCallback, useContext, useMemo, useState } from "react";
import {
  formatters,
  type Locale,
  readSavedLocale,
  resolveLocale,
  saveLocale,
  translate,
} from "../../../../../../../design/i18n.ts";
import { setFormatLocale } from "../analytics/format";
import { type EnglishText, en } from "./en";
import { ptBR } from "./pt-BR";

export type Key = keyof EnglishText;
export type T = (key: Key, params?: Record<string, string | number>) => string;

const DICTIONARIES: Record<Locale, Record<Key, string>> = { en, "pt-BR": ptBR };

type LocaleContext = {
  t: T;
  locale: Locale;
  setLocale(locale: Locale): void;
  format: ReturnType<typeof formatters>;
};

const Context = createContext<LocaleContext | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => {
    const preferred = typeof navigator !== "undefined" && Array.isArray(navigator.languages) ? navigator.languages : [];
    return resolveLocale(readSavedLocale(), preferred);
  });
  setFormatLocale(locale);
  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    saveLocale(next);
  }, []);
  const value = useMemo(
    () => ({
      locale,
      setLocale,
      t: (key: Key, params?: Record<string, string | number>) => translate(locale, DICTIONARIES[locale][key], params),
      format: formatters(locale),
    }),
    [locale, setLocale],
  );
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useT(): LocaleContext {
  const found = useContext(Context);
  if (!found) throw new Error("useT outside I18nProvider");
  return found;
}

/** A known `code` is translated; without one, the API's own message is shown, never an empty string. */
export function apiError(error: { code?: string; message: string }, t: T): string {
  const key = error.code ? (`trace.errors.${error.code}` as Key) : null;
  return key && key in en ? t(key) : error.message;
}
