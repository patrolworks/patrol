import type { Area } from "../types.ts";
import { en } from "./i18n/en.ts";
import { ptBR } from "./i18n/pt-BR.ts";

const patrolArea: Area = {
  id: "patrol",
  backend: "omnipatrol",
  title: "patrol.title",
  description: "patrol.description",
  order: 1,
  nav: [
    { label: "patrol.nav.board", hint: "patrol.nav.boardHint", path: "/patrol", order: 10 },
    { label: "patrol.nav.live", hint: "patrol.nav.liveHint", path: "/patrol/live", order: 20 },
    { label: "patrol.nav.workflows", hint: "patrol.nav.workflowsHint", path: "/patrol/workflows", order: 30 },
    { label: "patrol.nav.improve", hint: "patrol.nav.improveHint", path: "/patrol/improve", order: 40 },
  ],
  routes: [
    { path: "/patrol", load: () => import("./screens.tsx").then((m) => ({ default: m.BoardScreen })) },
    { path: "/patrol/cards/:id", load: () => import("./screens.tsx").then((m) => ({ default: m.CardScreen })) },
    { path: "/patrol/workflows", load: () => import("./screens.tsx").then((m) => ({ default: m.WorkflowsScreen })) },
    {
      path: "/patrol/workflows/:name",
      load: () => import("./screens.tsx").then((m) => ({ default: m.WorkflowsScreen })),
    },
    { path: "/patrol/live", load: () => import("./screens.tsx").then((m) => ({ default: m.LiveScreen })) },
    { path: "/patrol/improve", load: () => import("./screens.tsx").then((m) => ({ default: m.ImproveScreen })) },
  ],
  messages: { en, "pt-BR": ptBR },
};

export default patrolArea;
