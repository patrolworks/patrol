/** The deploy derives its settings from the shared patrol.yaml contract. */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";
import { type PatrolConfig, parsePatrolConfig } from "../contract/config/config.ts";

export const DEFAULT_POSTGRES_PORT = 5432;
export type DeployConfig = {
  patrol: PatrolConfig;
  stateDir: string;
  postgresPort: number;
  operators(repo: string): string[];
  requiredChecks(repo: string): string[];
  deploy(repo: string): string[] | null;
};

const registry = JSON.parse(readFileSync(join(import.meta.dir, "..", "modules.json"), "utf8")) as Record<
  string,
  { repository?: string }
>;
const moduleRepos = new Set(
  Object.values(registry).flatMap((entry) => {
    const prefix = "https://github.com/";
    return typeof entry?.repository === "string" && entry.repository.startsWith(prefix)
      ? [entry.repository.slice(prefix.length).replace(/\.git$/, "")]
      : [];
  }),
);

/** Reads the same contract as every consumer; no generated module settings are interpreted here. */
export function parseConfig(text: string, home: string): DeployConfig {
  const patrol = parsePatrolConfig(parse(text), home);
  const policy = (repo: string) => {
    const found = moduleRepos.has(repo) ? patrol.deploy : patrol.repositories[repo];
    if (!found) throw new Error(`no policy for ${repo}`);
    return found;
  };
  return {
    patrol,
    stateDir: patrol.state_dir,
    postgresPort: patrol.postgres.port,
    operators: (repo) => policy(repo).operators,
    requiredChecks: (repo) => policy(repo).required_checks,
    deploy: (repo) =>
      moduleRepos.has(repo) ? [join(home, ".patrol/current/patrol/deploy/deploy.sh"), "deploy"] : null,
  };
}

/** The standalone database command has a default before setup creates the configuration. */
export function readPostgresPort(path: string): number {
  if (!existsSync(path)) return DEFAULT_POSTGRES_PORT;
  return parseConfig(readFileSync(path, "utf8"), process.env.HOME ?? "/").postgresPort;
}

/** An absent config or namespace keeps the established installation names. */
export function readNamespace(path: string, home: string): string | undefined {
  if (!existsSync(path)) return undefined;
  return parseConfig(readFileSync(path, "utf8"), home).patrol.namespace;
}
