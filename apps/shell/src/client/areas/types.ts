import type { ComponentType } from "react";

export type MessageKey = string;
/** What a screen receives: the `:name` segments of its route, decoded. */
export type RouteProps = { params: Readonly<Record<string, string>> };
export type Area = {
  id: string;
  backend: "omnipatrol" | "tracepatrol" | "contextpatrol";
  /** The module's name: the heading of its group in the menu and of its card on home. */
  title: MessageKey;
  /** One line on what the module is for, shown on its card. */
  description: MessageKey;
  /** Where the module stands among the others. */
  order: number;
  /** `order` ranks the entries only against the others of this module. */
  nav: { label: MessageKey; hint?: MessageKey; path: string; order: number }[];
  routes: { path: string; load: () => Promise<{ default: ComponentType<RouteProps> }> }[];
  messages: { en: Record<MessageKey, string>; "pt-BR": Record<MessageKey, string> };
};
