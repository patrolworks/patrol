/**
 * The suite a CI job runs: every test Bun discovers in the repository, with the timeout the repository's own `test`
 * script asks for. The files are found rather than listed, so the same job serves the base — whose script names its
 * directories — and a module, whose script goes through its own runner first; and a test that lives outside the script
 * still runs here.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** The timeout the repository gives `bun test`, in milliseconds, or null when it asks for none. */
export function suiteTimeout(root: string = join(import.meta.dir, "../..")): string | null {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
    scripts?: Record<string, string>;
  };
  const script = pkg.scripts?.test ?? "";
  return /--timeout[=\s]+["']?(\d+)["']?/.exec(script)?.[1] ?? null;
}

/** The two arguments of a timeout, or none: a repository that asks for none gets the runner's default. */
export const timeoutArgs = (timeout: string | null): string[] => (timeout === null ? [] : ["--timeout", timeout]);
