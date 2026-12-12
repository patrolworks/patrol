#!/usr/bin/env bun
/**
 * `bun run install-e2e:local [base|all|<module>]`: the installation the CI job runs, by hand, on the family's own CI
 * user. Every other user is refused: on a machine that carries an installation, the container daemon of the user at
 * the keyboard is the daemon that installation runs on, and the container, volume and network names the deploy uses
 * are fixed — a local run there would recreate and remove it.
 */
import { userInfo } from "node:os";
import { join } from "node:path";
import { MODULES } from "../../deploy/plan.ts";
import { liveInstall, permitsRealInstall, Reported, RUNNER_USER } from "./live.ts";

/** What a hand run has to carry, because no Actions job is handing it over. Names only: never a value in a message. */
export const REQUIRED_ENV = [
  "PATROL_CI_APP_ID",
  "PATROL_CI_INSTALLATION_ID",
  "PATROL_CI_APP_KEY",
  "PATROL_CI_GIT_TOKEN",
  "PATROL_CI_PATROL_SHA",
] as const;

/** Why the module cases wait, in the words the operator gets: their ports are not this job's to choose. */
export const MODULES_WAIT =
  "the module cases wait for a namespace and ports an installation can choose — a module's port comes from its " +
  "manifest today, and the loopback belongs to the machine, so a module job next to an installation in use would " +
  "take its port (package N)";

/** What one target names: `base` is the shell alone, `all` every optional module, a name is that module. */
export function modulesOf(target: string): string[] {
  const optional = MODULES.filter((id) => id !== "patrol");
  if (target === "base") return [];
  if (target === "all") return optional;
  if (!optional.includes(target)) throw new Error(`unknown target ${target}: base, all, or ${optional.join(", ")}`);
  return [target];
}

/**
 * Why this run may not happen, or null when it may. One rule in one place, and the same one the CI job's own gate
 * applies: the user first, then the target, then what a hand run has to carry that a job would have handed over.
 */
export function refusal(target: string, user: string, env: Record<string, string | undefined>): string | null {
  if (!permitsRealInstall(env, user))
    return (
      `install-e2e:local runs only as the ${RUNNER_USER} user of the CI machine, and this process is ${user}. ` +
      "On any other user the container daemon is the one an installation in use runs on, and the container, volume " +
      "and network names the deploy uses are fixed: a local run would recreate and remove that installation. " +
      `As that user, PATROL_E2E_RUNNER=${RUNNER_USER} says a hand run is that job.`
    );
  let modules: string[];
  try {
    modules = modulesOf(target);
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  if (modules.length > 0) return `install-e2e:local ${target}: ${MODULES_WAIT}`;
  const missing = REQUIRED_ENV.filter((name) => (env[name] ?? "") === "");
  return missing.length === 0
    ? null
    : `install-e2e:local needs what a CI job hands over, in the environment: ${missing.join(", ")}`;
}

async function main(argv: string[]): Promise<number> {
  const target = argv.find((argument) => !argument.startsWith("-")) ?? "base";
  const reason = refusal(target, userInfo().username, process.env);
  if (reason !== null) {
    console.error(reason);
    return 2;
  }
  console.log(`install-e2e:local ${target}`);
  await liveInstall(join(import.meta.dir, "../.."), modulesOf(target));
  return 0;
}

if (import.meta.main)
  process.exit(
    await main(process.argv.slice(2)).catch((error: unknown) => {
      // A failure of the install is already on the log, printed before the teardown took the evidence apart.
      if (!(error instanceof Reported)) console.error(error instanceof Error ? error.message : "install failed");
      return 1;
    }),
  );
