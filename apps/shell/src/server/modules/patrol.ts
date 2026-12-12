import type { ModuleBackend } from "../registry.ts";

const toV1 = (path: string) => `/api/v1${path}`;

const patrol: ModuleBackend = {
  id: "patrol",
  backend: "omnipatrol",
  prefix: "/api/patrol",
  routes: [
    { method: "GET", pattern: /^\/cards$/, role: "viewer", credential: "read", upstream: toV1 },
    { method: "GET", pattern: /^\/cards\/[^/]+$/, role: "viewer", credential: "read", upstream: toV1 },
    { method: "GET", pattern: /^\/cards\/[^/]+\/inputs\/[^/]+$/, role: "viewer", credential: "read", upstream: toV1 },
    { method: "GET", pattern: /^\/cards\/[^/]+\/pull-reviews$/, role: "viewer", credential: "read", upstream: toV1 },
    { method: "GET", pattern: /^\/executions\/[^/]+\/events$/, role: "viewer", credential: "read", upstream: toV1 },
    {
      method: "GET",
      pattern: /^\/executions\/[^/]+\/artifacts\/(spec|plan|build-report|patch)$/,
      role: "viewer",
      credential: "read",
      upstream: toV1,
    },
    { method: "GET", pattern: /^\/live$/, role: "viewer", credential: "read", upstream: toV1 },
    { method: "GET", pattern: /^\/live\/stream$/, role: "viewer", credential: "read", upstream: toV1, stream: true },
    { method: "GET", pattern: /^\/improve$/, role: "viewer", credential: "read", upstream: toV1 },
    { method: "GET", pattern: /^\/workflows$/, role: "viewer", credential: "read", upstream: toV1 },
    { method: "GET", pattern: /^\/requests\/\d+$/, role: "viewer", credential: "read", upstream: toV1 },
    { method: "POST", pattern: /^\/cards$/, role: "operator", credential: "operator", upstream: toV1 },
    { method: "POST", pattern: /^\/cards\/[^/]+\/commands$/, role: "operator", credential: "operator", upstream: toV1 },
    { method: "POST", pattern: /^\/improve$/, role: "operator", credential: "operator", upstream: toV1 },
  ],
};

export default patrol;
