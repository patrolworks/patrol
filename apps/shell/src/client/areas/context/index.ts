import type { Area } from "../types.ts";
import { en } from "./i18n/en.ts";
import { ptBR } from "./i18n/pt-BR.ts";

const contextArea: Area = {
  id: "context",
  backend: "contextpatrol",
  title: "context.title",
  description: "context.description",
  order: 3,
  nav: [{ label: "context.nav.repositories", hint: "context.nav.repositoriesHint", path: "/context", order: 10 }],
  routes: [
    {
      path: "/context",
      load: () =>
        import("./screens.tsx").then((module) => ({
          default: module.RepositoriesScreen,
        })),
    },
    {
      path: "/context/repositories/:owner/:name",
      load: () =>
        import("./screens.tsx").then((module) => ({
          default: module.SnapshotsScreen,
        })),
    },
    {
      path: "/context/repositories/:owner/:name/snapshots/:sha",
      load: () =>
        import("./screens.tsx").then((module) => ({
          default: module.SnapshotScreen,
        })),
    },
  ],
  messages: { en, "pt-BR": ptBR },
};

export default contextArea;
