const sessionEvents = new EventTarget();
export function onSessionExpired(callback: () => void): () => void {
  sessionEvents.addEventListener("expired", callback);
  return () => sessionEvents.removeEventListener("expired", callback);
}
export function observeSession(response: Response): Response {
  if (response.status === 401) sessionEvents.dispatchEvent(new Event("expired"));
  return response;
}
export function apiFetch(module: string, path: string, init: RequestInit = {}): Promise<Response> {
  if (!/^[a-z][a-z0-9-]*$/.test(module) || !path.startsWith("/") || path.startsWith("//"))
    throw new Error("invalid module path");
  const headers = new Headers(init.headers);
  const method = (init.method ?? "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD") headers.set("X-Patrol-Request", "1");
  else headers.delete("X-Patrol-Request");
  return fetch(`/api/${module}${path}`, { ...init, headers, credentials: "same-origin" }).then(observeSession);
}
