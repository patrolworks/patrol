import { join } from "node:path";
import { pathToFileURL } from "node:url";

export type ModuleBackend = {
  id: string;
  backend: "omnipatrol" | "tracepatrol" | "contextpatrol";
  prefix: string;
  routes: {
    method: string;
    pattern: RegExp;
    role: "viewer" | "operator";
    upstream: (path: string) => string;
    credential: "read" | "operator";
    stream?: boolean;
    encodedSlash?: boolean;
  }[];
};

export async function loadBackends(dir: string): Promise<ModuleBackend[]> {
  const modules: ModuleBackend[] = [];
  for await (const path of new Bun.Glob("*.ts").scan({ cwd: dir, onlyFiles: true })) {
    const descriptor: unknown = (await import(pathToFileURL(join(dir, path)).href)).default;
    if (!valid(descriptor)) throw new Error(`invalid module descriptor: ${path}`);
    if (modules.some((item) => item.id === descriptor.id || item.prefix === descriptor.prefix))
      throw new Error(`duplicate module descriptor: ${path}`);
    modules.push(descriptor);
  }
  return modules.sort((a, b) => a.id.localeCompare(b.id));
}

function valid(value: unknown): value is ModuleBackend {
  if (!value || typeof value !== "object") return false;
  const m = value as ModuleBackend;
  return (
    typeof m.id === "string" &&
    /^[a-z][a-z0-9-]*$/.test(m.id) &&
    ["omnipatrol", "tracepatrol", "contextpatrol"].includes(m.backend) &&
    m.prefix === `/api/${m.id}` &&
    Array.isArray(m.routes) &&
    m.routes.every(
      (r) =>
        typeof r.method === "string" &&
        /^[A-Z]+$/.test(r.method) &&
        r.pattern instanceof RegExp &&
        !r.pattern.global &&
        !r.pattern.sticky &&
        ["viewer", "operator"].includes(r.role) &&
        ["read", "operator"].includes(r.credential) &&
        typeof r.upstream === "function" &&
        (r.stream === undefined || typeof r.stream === "boolean") &&
        (r.encodedSlash === undefined || typeof r.encodedSlash === "boolean"),
    )
  );
}
