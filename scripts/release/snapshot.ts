#!/usr/bin/env bun
/**
 * The source snapshot of a release: the tree of the release checkout, with the release matrix emptied, as a root commit.
 *
 * `modules.json` carries the pins of a published family; the snapshot that becomes the root of a release history must
 * carry none, or the root would point at commits that the cut rewrites. The emptying is done here, by code — a cut that
 * inherits the file from a development checkout cannot ship its pins by accident.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/** The registry with no module pinned: what a source snapshot carries. */
export function emptyModules(registry: string): string {
  const parsed = JSON.parse(registry) as { release?: { modules?: Record<string, unknown> } };
  if (parsed.release === undefined) throw new Error("modules.json has no release");
  parsed.release.modules = {};
  return `${JSON.stringify(parsed, null, 2)}\n`;
}

const git = (args: string[]): string => {
  const result = Bun.spawnSync(["git", ...args], { stdout: "pipe", stderr: "pipe" });
  if (result.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${result.stderr.toString().trim()}`);
  return result.stdout.toString().trim();
};

if (import.meta.main) {
  try {
    const [checkout, message] = process.argv.slice(2);
    if (checkout === undefined || message === undefined) throw new Error("usage: snapshot.ts <checkout> <message>");
    writeFileSync(join(checkout, "modules.json"), emptyModules(readFileSync(join(checkout, "modules.json"), "utf8")));
    git(["-C", checkout, "add", "modules.json"]);
    const tree = git(["-C", checkout, "write-tree"]);
    const commit = git(["-C", checkout, "commit-tree", tree, "-m", message]);
    const branch = git(["-C", checkout, "symbolic-ref", "--short", "HEAD"]);
    git(["-C", checkout, "update-ref", `refs/heads/${branch}`, commit]);
    git(["-C", checkout, "reset", "--quiet", "--hard", commit]);
    console.log(commit);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(2);
  }
}
