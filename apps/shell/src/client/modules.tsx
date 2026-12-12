import { createContext, type ReactNode, useContext } from "react";
import type { ModuleStatus } from "../server/installed.ts";

const ModulesContext = createContext<readonly ModuleStatus[]>([]);

/** Gives every screen the status of the modules, so one area can link to another only when that module is up. */
export function ModulesProvider({ modules, children }: { modules: readonly ModuleStatus[]; children: ReactNode }) {
  return <ModulesContext.Provider value={modules}>{children}</ModulesContext.Provider>;
}

/** True when the backend is installed and healthy. */
export function useModuleActive(backend: string): boolean {
  return useContext(ModulesContext).some((module) => module.id === backend && module.installed && module.healthy);
}
