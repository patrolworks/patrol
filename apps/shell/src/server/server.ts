import { resolve } from "node:path";
import type { AuthRoutes } from "./auth-routes.ts";
import { checkCsrf } from "./csrf.ts";
import { moduleStatus, readInstalled } from "./installed.ts";
import { redactStream } from "./redact.ts";
import type { ModuleBackend } from "./registry.ts";
import { staticResponse, trustedHost } from "./static.ts";

export type Session = { username: string; role: "viewer" | "operator" };
export type ShellOptions = {
  port: number;
  host: string;
  trustedHosts: readonly string[];
  patrolHome: string;
  modules: readonly ModuleBackend[];
  urls: Record<string, string>;
  webRoot?: string;
  themeFile?: string;
  timeoutMs?: number;
  auth?: AuthRoutes;
  getSession(request: Request): Session | null | Promise<Session | null>;
  getCredential(backend: ModuleBackend["backend"], kind: "read" | "operator"): string | null;
};

const MAX_BODY = 1024 * 1024;
const PASSED = ["content-type", "cache-control"];
const passHeaders = (from: Headers): Headers => {
  const out = new Headers();
  for (const name of PASSED) {
    const value = from.get(name);
    if (value) out.set(name, value);
  }
  return out;
};
const error = (status: number, code: string) =>
  Response.json({ error: { code, message: code.replaceAll("_", " ") } }, { status });

export function startShell(options: ShellOptions): { port: number; stop(): void } {
  const server = Bun.serve({
    hostname: options.host,
    port: options.port,
    fetch: async (request, listener) => {
      const url = new URL(request.url);
      if (!trustedHost(request, options.trustedHosts)) return error(421, "untrusted_host");
      if (!checkCsrf(request, options.trustedHosts)) return error(403, "csrf");
      if (url.pathname === "/health/live") return Response.json({ status: "live" });
      if (url.pathname.startsWith("/auth/")) {
        return options.auth
          ? options.auth
              .handle(request, listener.requestIP(request)?.address ?? "unknown")
              .catch(() => error(503, "database_unavailable"))
          : error(404, "not_found");
      }
      if (!url.pathname.startsWith("/api/"))
        return staticResponse(
          request,
          options.webRoot ?? resolve(import.meta.dir, "../../dist"),
          options.themeFile ?? resolve(import.meta.dir, "../../../../design/theme-init.js"),
        );
      let session: Session | null;
      try {
        session = await options.getSession(request);
      } catch {
        return error(503, "database_unavailable");
      }
      if (!session) return error(401, "unauthorized");
      if (url.pathname === "/api/modules") {
        if (request.method !== "GET") return error(405, "method_not_allowed");
        const modules = await Promise.all(
          options.modules.map((module) =>
            moduleStatus(
              options.patrolHome,
              module.backend,
              options.urls[module.backend] ?? "",
              Boolean(options.getCredential(module.backend, "read")),
            ),
          ),
        );
        return Response.json({ modules });
      }
      if (/%5c|%00/i.test(url.pathname) || url.pathname.includes("\\")) return error(404, "not_found");
      const module = options.modules.find((item) => url.pathname.startsWith(`${item.prefix}/`));
      if (!module) return error(404, "not_found");
      const path = url.pathname.slice(module.prefix.length);
      const slashed = /%2f/i.test(path);
      let decoded: string;
      try {
        decoded = decodeURIComponent(path);
      } catch {
        return error(404, "not_found");
      }
      if (
        decoded.split("/").some((part) => part === "." || part === "..") ||
        decoded.includes("\\") ||
        /%2f|%5c|%2e|%25/i.test(decoded) ||
        // biome-ignore lint/suspicious/noControlCharactersInRegex: a raw control byte or ?# would cut the path and leave the allowlist
        /[?#\u0000-\u001f\u007f]/.test(decoded)
      )
        return error(404, "not_found");
      // `%2F` stays inside one segment and reaches the module encoded, but only on a route that declares it (an id that holds a slash).
      const candidates = module.routes.filter((route) =>
        route.encodedSlash ? route.pattern.test(path) : !slashed && route.pattern.test(decoded),
      );
      if (!candidates.length) return error(404, "not_found");
      const route = candidates.find((item) => item.method === request.method);
      if (!route) return error(405, "method_not_allowed");
      if (route.role === "operator" && session.role !== "operator") return error(403, "forbidden");
      if (!readInstalled(options.patrolHome, module.backend)) return error(404, "module_not_installed");
      const credential = options.getCredential(module.backend, route.credential);
      const base = options.urls[module.backend];
      if (!credential || !base) return error(502, "module_unavailable");
      const headers = new Headers();
      const contentType = request.headers.get("content-type");
      if (contentType) headers.set("content-type", contentType);
      headers.set("authorization", `Bearer ${credential}`);
      if (module.backend === "omnipatrol") headers.set("x-patrol-request", "1");
      try {
        const target = new URL(route.upstream(route.encodedSlash ? path : decoded) + url.search, base);
        if (target.origin !== new URL(base).origin) return error(404, "not_found");
        const length = Number(request.headers.get("content-length") ?? 0);
        if (length > MAX_BODY) return error(413, "body_too_large");
        const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer();
        if (body && body.byteLength > MAX_BODY) return error(413, "body_too_large");
        const signal = route.stream
          ? request.signal
          : AbortSignal.any([request.signal, AbortSignal.timeout(options.timeoutMs ?? 15000)]);
        const init: RequestInit = { method: request.method, headers, signal };
        if (body) init.body = body;
        const response = await fetch(target, init);
        if (response.status === 401 || response.status === 403) return error(502, "module_credential");
        const secrets = (["omnipatrol", "tracepatrol", "contextpatrol"] as const)
          .flatMap((backend) => [options.getCredential(backend, "read"), options.getCredential(backend, "operator")])
          .filter((value): value is string => value !== null);
        const protect = (value: Response) => {
          const outgoing = passHeaders(value.headers);
          for (const [name, header] of outgoing) {
            let safe = header;
            for (const secret of secrets) if (secret) safe = safe.replaceAll(secret, "[redacted]");
            outgoing.set(name, safe);
          }
          return new Response(value.body ? redactStream(value.body, secrets) : null, {
            status: value.status,
            headers: outgoing,
          });
        };
        if (response.ok) return protect(response);
        const detail = (await response.json().catch(() => null)) as { error?: unknown } | null;
        if (
          detail &&
          typeof detail.error === "object" &&
          detail.error !== null &&
          typeof (detail.error as { code?: unknown }).code === "string" &&
          typeof (detail.error as { message?: unknown }).message === "string"
        )
          return protect(Response.json(detail, { status: response.status }));
        return error(response.status, "module_error");
      } catch (exc) {
        return exc instanceof DOMException && exc.name === "TimeoutError"
          ? error(504, "module_timeout")
          : error(502, "module_unavailable");
      }
    },
  });
  if (server.port === undefined) throw new Error("shell server has no port");
  return { port: server.port, stop: () => server.stop(true) };
}
