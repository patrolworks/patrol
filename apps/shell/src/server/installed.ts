import { readFileSync } from "node:fs";
import { join } from "node:path";

export type ModuleStatus = {
  id: string;
  installed: boolean;
  healthy: boolean;
  version: string | null;
  reason?: string;
};
type HealthOptions = {
  now?: () => number;
  fetch?: (url: URL, init: RequestInit) => Promise<Response>;
  timeoutMs?: number;
};
const cache = new Map<string, { at: number; healthy: boolean }>();

export function readInstalled(patrolHome: string, backend: string): { sha: string } | null {
  if (!/^[a-z][a-z0-9-]*$/.test(backend)) return null;
  try {
    const parsed = JSON.parse(readFileSync(join(patrolHome, "installed", `${backend}.json`), "utf8")) as {
      sha?: unknown;
    };
    return typeof parsed.sha === "string" && parsed.sha.length > 0 ? { sha: parsed.sha } : null;
  } catch {
    return null;
  }
}

export async function moduleStatus(
  patrolHome: string,
  backend: string,
  url: string,
  hasCredential: boolean,
  options: HealthOptions = {},
): Promise<ModuleStatus> {
  const installed = readInstalled(patrolHome, backend);
  if (!installed) return { id: backend, installed: false, healthy: false, version: null, reason: "not-installed" };
  const version = installed.sha.slice(0, 7);
  if (!hasCredential) return { id: backend, installed: true, healthy: false, version, reason: "no-credential" };
  const now = (options.now ?? Date.now)();
  const key = `${patrolHome}\0${backend}\0${url}`;
  const old = cache.get(key);
  if (old && now - old.at >= 0 && now - old.at < 5000)
    return {
      id: backend,
      installed: true,
      healthy: old.healthy,
      version,
      ...(old.healthy ? {} : { reason: "unavailable" }),
    };
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let healthy = false;
  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error("health timeout"));
      }, options.timeoutMs ?? 2000);
    });
    const response = await Promise.race([
      (options.fetch ?? fetch)(new URL("/health", url), { signal: controller.signal }),
      timeout,
    ]);
    healthy = response.status === 200;
  } catch {
    healthy = false;
  } finally {
    if (timer) clearTimeout(timer);
  }
  cache.set(key, { at: now, healthy });
  return { id: backend, installed: true, healthy, version, ...(healthy ? {} : { reason: "unavailable" }) };
}
