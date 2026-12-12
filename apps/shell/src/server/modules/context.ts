import type { ModuleBackend } from "../registry.ts";

const upstream = (path: string) => `/v1${path}`;
const read = (method: string, pattern: RegExp) => ({
  method,
  pattern,
  role: "viewer" as const,
  credential: "read" as const,
  upstream,
});

const repository = "/repositories/[^/]+/[^/]+";

export default {
  id: "context",
  backend: "contextpatrol",
  prefix: "/api/context",
  routes: [
    read("GET", /^\/repositories$/),
    read("GET", new RegExp(`^${repository}/snapshots$`)),
    read("GET", new RegExp(`^${repository}/snapshots/[^/]+$`)),
    read("GET", new RegExp(`^${repository}/snapshots/[^/]+/documents$`)),
  ],
} satisfies ModuleBackend;
