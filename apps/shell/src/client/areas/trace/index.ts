import type { Area } from "../types.ts";
import { en } from "./i18n/en.ts";
import { ptBR } from "./i18n/pt-BR.ts";

/** `compare` is one page with two modes, and `sessions` keeps its path: the OmniPatrol links to `/trace/sessions`. */
const NAV = [
  { name: "overview", path: "/trace" },
  { name: "sessions", path: "/trace/sessions" },
  { name: "arena", path: "/trace/compare" },
  { name: "tools", path: "/trace/tools" },
  { name: "memories", path: "/trace/memories" },
] as const;
const paths = NAV.map((entry) => entry.path);
const load = () => import("./screen.tsx");
export default {
  id: "trace",
  backend: "tracepatrol",
  title: "trace.title",
  description: "trace.description",
  order: 2,
  nav: NAV.map((entry, order) => ({
    label: `trace.nav.${entry.name}`,
    hint: `trace.nav.${entry.name}Hint`,
    path: entry.path,
    order: 10 * (order + 1),
  })),
  routes: [...paths, "/trace/sessions/:scope/:id"].map((path) => ({ path, load })),
  messages: { en: en, "pt-BR": ptBR },
} satisfies Area;
