export function checkCsrf(request: Request, trustedHosts: readonly string[]): boolean {
  if (request.method === "GET" || request.method === "HEAD") return true;
  if (request.headers.get("x-patrol-request") !== "1") return false;
  const origin = request.headers.get("origin");
  const host = request.headers.get("host")?.toLowerCase();
  if (!origin || !host) return false;
  try {
    const url = new URL(origin);
    if (
      (url.protocol !== "https:" && url.protocol !== "http:") ||
      url.username ||
      url.password ||
      url.origin !== origin ||
      url.host.toLowerCase() !== host
    )
      return false;
    return trustedHosts.some(
      (entry) => entry.toLowerCase() === url.host.toLowerCase() || entry.toLowerCase() === url.hostname.toLowerCase(),
    );
  } catch {
    return false;
  }
}
