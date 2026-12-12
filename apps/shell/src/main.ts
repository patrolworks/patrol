import { homedir } from "node:os";
import { join } from "node:path";
import { createAuthRoutes } from "./server/auth-routes.ts";
import { loadShellConfig } from "./server/config.ts";
import { openShellDb } from "./server/db.ts";
import { whereOf, wrapped } from "./server/failure.ts";
import { loadBackends } from "./server/registry.ts";
import { credentialsOf, loadShellSecrets } from "./server/secrets.ts";
import { startShell } from "./server/server.ts";

export type ShellPaths = { config: string; secrets: string; patrolHome: string };
export function defaultPaths(
  env: Record<string, string | undefined> = process.env,
  home: string = homedir(),
): ShellPaths {
  const config = env.XDG_CONFIG_HOME ?? join(home, ".config");
  return {
    config: join(config, "patrol", "shell.yaml"),
    secrets: join(config, "patrol", "shell-secrets.env"),
    patrolHome: env.PATROL_HOME ?? join(home, ".patrol"),
  };
}
export async function startFromFiles(
  paths: ShellPaths,
  options: { modulesDir?: string; readSecrets?: typeof loadShellSecrets } = {},
): Promise<{ port: number; stop(): Promise<void> }> {
  const config = loadShellConfig(paths.config);
  const secrets = (options.readSecrets ?? loadShellSecrets)(paths.secrets);
  if (!secrets.PATROL_SHELL_DATABASE_URL) throw new Error("Shell database URL is missing");
  const db = await openShellDb(secrets.PATROL_SHELL_DATABASE_URL);
  try {
    const auth = createAuthRoutes(db);
    const modules = await loadBackends(options.modulesDir ?? join(import.meta.dir, "server", "modules"));
    const urls = Object.fromEntries(Object.entries(config.modules).map(([backend, module]) => [backend, module.url]));
    const app = startShell({
      host: config.shell.host,
      port: config.shell.port,
      trustedHosts: config.shell.trusted_hosts,
      patrolHome: paths.patrolHome,
      modules,
      urls,
      auth,
      getSession: auth.getSession,
      getCredential: credentialsOf(secrets, modules),
    });
    return {
      port: app.port,
      async stop() {
        app.stop();
        await db.end();
      },
    };
  } catch (error) {
    await db.end();
    // The cause stays on the error for startFailure(): its kind, code and place are safe to print, its message is not.
    throw wrapped("Unable to start shell service", error);
  }
}
/**
 * What a failed start may say about itself: the kind of error, its code (ECONNREFUSED, EADDRINUSE, ENOENT, a SQLSTATE) and
 * the file and line it was raised at, never its message, which can carry a path, a host or a credential. Without it an
 * operator reads only "could not start".
 */
export function startFailure(error: unknown): string {
  if (!(error instanceof Error)) return "Shell service could not start";
  const safe = (value: unknown) =>
    typeof value === "string" && /^[A-Za-z0-9_]{1,40}$/.test(value) ? value : undefined;
  const kind = safe(error.name) ?? "Error";
  const code = safe((error as { code?: unknown }).code);
  const raised = (error as { where?: unknown }).where;
  const where = typeof raised === "string" && /^[A-Za-z0-9_.-]{1,60}:\d{1,6}$/.test(raised) ? raised : whereOf(error);
  return `Shell service could not start (${[kind, code, where === undefined ? undefined : `at ${where}`].filter(Boolean).join(" ")})`;
}
if (import.meta.main) {
  startFromFiles(defaultPaths()).then(
    (app) => process.stderr.write(`patrol shell listening on ${app.port}\n`),
    (error) => {
      process.stderr.write(`${startFailure(error)}\n`);
      process.exitCode = 1;
    },
  );
}
