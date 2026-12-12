#!/usr/bin/env bun
/**
 * The suite on a host that is already busy: three ports a developer's machine answers on are taken here, the home is
 * empty, and the only failures allowed are the ones that say no PostgreSQL was given — the databases this job does not
 * start. Anything else is a test that needed the host, which is the class that cost four cycles on a runner.
 */
import { mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { suiteTimeout, timeoutArgs } from "./suite.ts";

/** The ports the suite must never need: PostgreSQL's, the disposable test database's, and the shell's. */
export const HOSTILE_PORTS = [5432, 55432, 3210] as const;
/** The one failure this job allows: a suite that needs a database the job did not start. */
export const ALLOWED_FAILURE = "Start a disposable PostgreSQL";

export type Failure = { file: string; name: string; message: string };

/** The failures of a junit report, with the message each test printed. */
export function failuresOf(xml: string): Failure[] {
  const found: Failure[] = [];
  // A passing testcase closes on itself, and its `/>` would otherwise be read as the start of a body that swallows the
  // next testcase's failure.
  const body = xml.replace(/<testcase\b[^>]*\/>/g, "");
  for (const match of body.matchAll(/<testcase\b([^>]*)>([\s\S]*?)<\/testcase>/g)) {
    const attributes = match[1] ?? "";
    const body = match[2] ?? "";
    if (!/<(failure|error)\b/.test(body)) continue;
    const name = /name="([^"]*)"/.exec(attributes)?.[1] ?? "";
    const file = /file="([^"]*)"/.exec(attributes)?.[1] ?? "";
    // A failed test is `<failure>`; a file that could not even reach its tests is `<error>`, and both are failures of
    // the suite this job reads.
    const message = (/<(?:failure|error)\b[^>]*message="([^"]*)"/.exec(body)?.[1] ?? "")
      .replaceAll("&quot;", '"')
      .replaceAll("&amp;", "&")
      .replaceAll("&lt;", "<")
      .replaceAll("&gt;", ">")
      .replaceAll("&#10;", "\n");
    found.push({ file, name, message });
  }
  return found;
}

/** What fails the job: the failures that are not the missing database. */
export function unexpected(failures: readonly Failure[]): Failure[] {
  return failures.filter((failure) => !failure.message.includes(ALLOWED_FAILURE));
}

const summary = (failures: readonly Failure[]) =>
  failures
    .map((failure) => `- ${failure.file} :: ${failure.name}: ${failure.message.split(/\r?\n/)[0] ?? ""}`)
    .join("\n");

if (import.meta.main) {
  const home = mkdtempSync(join(tmpdir(), "patrol-hostile-home-"));
  mkdirSync(home, { recursive: true });
  // The ports, taken by this job for as long as the suite runs: a test that wants one of them fails here, not on a runner.
  // A port the machine already answers on is just as hostile as one this job takes: either way the suite meets it taken.
  const listeners = HOSTILE_PORTS.flatMap((port) => {
    try {
      return [Bun.listen({ hostname: "127.0.0.1", port, socket: { data() {} } })];
    } catch {
      console.log(`hostile host: ${port} was already taken`);
      return [];
    }
  });
  const junit = join(home, "junit.xml");
  try {
    console.log(`hostile host: ${HOSTILE_PORTS.join(", ")} taken; HOME is ${home}`);
    const ran = Bun.spawnSync(
      [process.execPath, "test", ...timeoutArgs(suiteTimeout()), "--reporter=junit", `--reporter-outfile=${junit}`],
      { env: { ...process.env, HOME: home }, stdout: "inherit", stderr: "inherit" },
    );
    const failures = failuresOf(readFileSync(junit, "utf8"));
    const bad = unexpected(failures);
    console.log(`hostile host: ${failures.length} failure(s), ${bad.length} of them unexpected`);
    if (bad.length > 0) {
      console.log(summary(bad));
      const step = process.env.GITHUB_STEP_SUMMARY;
      if (step) await Bun.write(step, `## Hostile host: unexpected failures\n${summary(bad)}\n`);
      process.exit(1);
    }
    const step = process.env.GITHUB_STEP_SUMMARY;
    if (step) await Bun.write(step, "## Hostile host\n\nNo test needed the host's ports, its home or its network.\n");
    // The suite's own exit is 1 while a database is missing; this job's answer is the failures it read.
    process.exit(ran.exitCode === 0 || failures.length > 0 ? 0 : 1);
  } finally {
    for (const listener of listeners) listener.stop(true);
  }
}
