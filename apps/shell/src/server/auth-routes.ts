import type { SQL } from "bun";
import { createSession, destroySession, getSession } from "./sessions.ts";
import { clearFailures, isBlocked, recordFailure } from "./throttle.ts";
import { stillCurrent, verifyCredentials } from "./users.ts";

export type AuthRoutes = ReturnType<typeof createAuthRoutes>;
const cookieName = "patrol_session";
const cookieFlags = "HttpOnly; Secure; SameSite=Strict; Path=/";
const failure = (status: number, code: string, headers?: HeadersInit) =>
  Response.json({ error: { code, message: code.replaceAll("_", " ") } }, { status, ...(headers ? { headers } : {}) });
function cookieId(request: Request): string | null {
  const cookies = (request.headers.get("cookie") ?? "").split(";").map((part) => part.trim());
  const matches = cookies.filter((part) => part.startsWith(`${cookieName}=`));
  if (matches.length !== 1) return null;
  const id = matches[0]?.slice(cookieName.length + 1) ?? "";
  return /^[A-Za-z0-9_-]{43}$/.test(id) ? id : null;
}

export function createAuthRoutes(db: SQL, now: () => number = () => Math.floor(Date.now() / 1000)) {
  const sessionFor = async (request: Request) => {
    const id = cookieId(request);
    return id ? getSession(db, id, now()) : null;
  };
  const handle = async (request: Request, ip: string): Promise<Response> => {
    const path = new URL(request.url).pathname;
    if (path === "/auth/me" && request.method === "GET") {
      const user = await sessionFor(request);
      return user ? Response.json({ username: user.username, role: user.role }) : failure(401, "unauthorized");
    }
    if (path === "/auth/logout" && request.method === "POST") {
      const id = cookieId(request);
      if (id) await destroySession(db, id);
      return new Response(null, {
        status: 204,
        headers: { "set-cookie": `${cookieName}=; ${cookieFlags}; Max-Age=0` },
      });
    }
    if (path !== "/auth/login" || request.method !== "POST") return failure(404, "not_found");
    if (Number(request.headers.get("content-length") ?? 0) > 16384) return failure(401, "invalid_credentials");
    const input = (await request.json().catch(() => null)) as { username?: unknown; password?: unknown } | null;
    if (
      !input ||
      typeof input.username !== "string" ||
      typeof input.password !== "string" ||
      input.username.length > 128 ||
      input.password.length > 4096
    )
      return failure(401, "invalid_credentials");
    const username = input.username;
    const initial = await isBlocked(db, username, ip, now());
    if (initial.blocked) return failure(429, "rate_limited", { "retry-after": String(initial.retryAfter) });
    const verified = await verifyCredentials(db, username, input.password);
    const result = await db.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended(${JSON.stringify([username, ip])}, 0))`;
      const current = await isBlocked(tx, username, ip, now());
      if (current.blocked) return { kind: "blocked" as const, retryAfter: current.retryAfter };
      const user = verified && (await stillCurrent(tx, verified.user.id, verified.hash)) ? verified.user : null;
      if (!user) {
        await recordFailure(tx, username, ip, now());
        return { kind: "invalid" as const };
      }
      await clearFailures(tx, username, ip);
      return { kind: "ok" as const, id: (await createSession(tx, user.id, now())).id };
    });
    if (result.kind === "blocked") return failure(429, "rate_limited", { "retry-after": String(result.retryAfter) });
    if (result.kind === "invalid") return failure(401, "invalid_credentials");
    return new Response(null, { status: 204, headers: { "set-cookie": `${cookieName}=${result.id}; ${cookieFlags}` } });
  };
  return { getSession: sessionFor, handle };
}
