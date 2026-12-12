import type { ReactNode } from "react";
import { createContext, useContext } from "react";

export type CurrentSession = { username: string; role: "viewer" | "operator" };
export const SessionContext = createContext<CurrentSession | null>(null);
export const useSession = () => useContext(SessionContext);
export function OperatorOnly({ children }: { children: ReactNode }) {
  return useSession()?.role === "operator" ? children : null;
}
