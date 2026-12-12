/** The context area's locale provider, built on the shared design core. */
import { createContext, type ReactNode, useContext, useMemo } from "react";
import {
  formatters,
  type Locale,
  readSavedLocale,
  resolveLocale,
  translate,
} from "../../../../../../../design/i18n.ts";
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

/** A known `code` is translated; without one, the API's own message is shown, never an empty string. */
export function apiError(error: { code?: string; message: string }, t: T): string {
  const key = error.code ? (`context.errors.${error.code}` as Key) : null;
  return key && key in en ? t(key) : error.message;
}
