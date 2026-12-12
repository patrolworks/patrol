/**
 * A read of a public repository that GitHub refused for a moment. The deploy's reads are anonymous, so a refusal is a
 * rate limit or a network that had a bad second, not a credential to add: it is retried with a growing pause, and a
 * refusal that survives every attempt is named with what it may mean — a rate limit, or a repository that is private and
 * needs the App.
 */
import { rmSync } from "node:fs";
import type { Exec } from "./machine.ts";

/** The pauses between attempts: four attempts in all, and no pause after the last. */
export const RETRY_DELAYS_MS = [2_000, 5_000, 15_000] as const;

/**
 * The three digits a refused read leaves in git's own words, and only there: `returned error: 403` or `HTTP 403`. A bare
 * number is not a refusal — a path, a temp directory or a checksum can carry the same digits, and a retry for those is
 * minutes of waiting for nothing.
 */
const REFUSAL = /(?:returned error:|HTTP)\s*(403|429|500|502|503|504)\b/i;

export function refusalOf(text: string): string | null {
  const found = REFUSAL.exec(text);
  return found?.[1] ?? null;
}

/** What is said after the last attempt: the status, how many attempts, and the two causes worth checking. */
export function refusedMessage(status: string, attempts: number): string {
  return (
    `GitHub refused anonymous access (${status}) after ${attempts} attempts: ` +
    "rate limit, or a private repository that needs the App"
  );
}

export type GitRetry = {
  exec: Exec;
  /** The pause between attempts; a test gives its own, so a retry is not a test's wall clock. */
  sleep?: (ms: number) => Promise<void>;
};

/**
 * One git read, retried while GitHub refuses it. `fresh` is a path that must not survive a failed attempt — a mirror or
 * a tree half written — so the next attempt starts from nothing instead of failing on what the last one left.
 */
export async function gitRead(
  options: GitRetry,
  argv: string[],
  settings: { env: Record<string, string>; fresh?: string },
): Promise<string> {
  const sleep = options.sleep ?? ((ms: number) => Bun.sleep(ms));
  const attempts = RETRY_DELAYS_MS.length + 1;
  let last: { code: number; out: string; err: string } | null = null;
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (attempt > 0 && settings.fresh !== undefined) rmFresh(settings.fresh);
    const result = await options.exec(argv, { env: settings.env });
    if (result.code === 0) return result.out;
    last = result;
    const status = refusalOf(`${result.out}\n${result.err}`);
    // Anything that is not a refusal — a 404, a repository that is not there — is the caller's to read as it is.
    if (status === null || attempt === attempts - 1) {
      if (status !== null) throw new Error(refusedMessage(status, attempt + 1));
      break;
    }
    await sleep(RETRY_DELAYS_MS[attempt] ?? 0);
  }
  throw new Error(`${argv[0]} failed: ${`${last?.out ?? ""}\n${last?.err ?? ""}`.trim().slice(-1500)}`);
}

function rmFresh(path: string): void {
  try {
    rmSync(path, { recursive: true, force: true });
  } catch {
    // A path that cannot be removed is reported by the next attempt, with git's own words.
  }
}
