import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { ModuleStatus } from "../../../server/installed.ts";
import { ModulesProvider } from "../../modules.tsx";
import { type CurrentSession, SessionContext } from "../../session.tsx";
import { I18nProvider } from "./i18n/index.tsx";

export type RenderOptions = {
  role?: "viewer" | "operator";
  modules?: readonly ModuleStatus[];
  locale?: "en" | "pt-BR";
};

export function render(node: ReactNode, options: RenderOptions = {}): string {
  const session: CurrentSession = { username: "tester", role: options.role ?? "viewer" };
  const modules: readonly ModuleStatus[] = options.modules ?? [
    { id: "omnipatrol", installed: true, healthy: true, version: "1234567" },
  ];
  return renderToStaticMarkup(
    <SessionContext.Provider value={session}>
      <ModulesProvider modules={modules}>
        <I18nProvider locale={options.locale ?? "en"}>{node}</I18nProvider>
      </ModulesProvider>
    </SessionContext.Provider>,
  );
}
