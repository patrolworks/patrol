import type { ModuleBackend } from "../registry.ts";

const upstream = (path: string) => `/v1${path}`;
const read = (method: string, pattern: RegExp, encodedSlash = false) => ({
  method,
  pattern,
  role: "viewer" as const,
  credential: "read" as const,
  upstream,
  ...(encodedSlash ? { encodedSlash: true } : {}),
});

export default {
  id: "trace",
  backend: "tracepatrol",
  prefix: "/api/trace",
  routes: [
    read("GET", /^\/scopes$/),
    read("GET", /^\/scopes\/[^/]+\/sessions$/),
    read("GET", /^\/scopes\/[^/]+\/sessions\/[^/]+$/, true),
    read("GET", /^\/scopes\/[^/]+\/metrics$/),
    ...["compare", "trends", "tools", "facets", "sessions/search", "memories/list", "memories/recall"].map((path) =>
      read("POST", new RegExp(`^/${path}$`)),
    ),
  ],
} satisfies ModuleBackend;
