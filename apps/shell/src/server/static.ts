import { realpath, stat } from "node:fs/promises";
import { isAbsolute, relative, resolve } from "node:path";

const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
export function trustedHost(request: Request, trusted: readonly string[]): boolean {
  const raw = request.headers.get("host")?.toLowerCase();
  if (!raw || /[\s/@\\]/.test(raw)) return false;
  try {
    const url = new URL(`http://${raw}`);
    return trusted.some((entry) => entry.toLowerCase() === url.host || entry.toLowerCase() === url.hostname);
  } catch {
    return false;
  }
}

export async function staticResponse(request: Request, webRoot: string, themeFile: string): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") return new Response("Method not allowed", { status: 405 });
  const url = new URL(request.url);
  // Everything that is not a file of the build or an API route is the shell's: the client decides what a path means,
  // including a path it does not know, which is its own 404 page.
  const spa = !/^\/(api|auth|assets)\//.test(url.pathname) && url.pathname !== "/theme-init.js";
  try {
    const headers = new Headers({
      "content-security-policy": CSP,
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    });
    if (url.pathname === "/theme-init.js") {
      headers.set("cache-control", "no-cache");
      headers.set("content-type", "application/javascript; charset=utf-8");
      return new Response(Bun.file(themeFile), { headers });
    }
    const root = await realpath(webRoot);
    const path = decodeURIComponent(spa ? "/index.html" : url.pathname);
    const file = await realpath(resolve(root, `.${path}`));
    const rel = relative(root, file);
    if (rel.startsWith("..") || isAbsolute(rel) || !(await stat(file)).isFile())
      return new Response("Not found", { status: 404 });
    if (path.startsWith("/assets/")) headers.set("cache-control", "public, max-age=31536000, immutable");
    return new Response(Bun.file(file), { headers });
  } catch {
    return new Response("Not found", { status: 404 });
  }
}
