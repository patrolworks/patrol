import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { callerProblem, callerRefs, overlayRegistry, prepareBare } from "./module-caller.ts";

const A = "a".repeat(40);
const B = "b".repeat(40);
const C = "c".repeat(40);

test("only the base and the module under test move; every other pin is preserved", () => {
  const registry = { release: { modules: { tracepatrol: { sha: B }, contextpatrol: { sha: C } } } };
  const next = overlayRegistry(registry, A, "omnipatrol", C);
  expect(next.release?.modules).toEqual({
    tracepatrol: { sha: B },
    contextpatrol: { sha: C },
    patrol: { sha: A },
    omnipatrol: { sha: C },
  });
  expect(registry.release.modules).toEqual({ tracepatrol: { sha: B }, contextpatrol: { sha: C } });
  expect(() => overlayRegistry(registry, "main", "omnipatrol", C)).toThrow("invalid patrol ref");
  expect(() => overlayRegistry(registry, A, "omnipatrol", "main")).toThrow("invalid omnipatrol sha");
});

test("the bare remote carries the exact checkout head, never a moving main", () => {
  const root = mkdtempSync(join(tmpdir(), "patrol-caller-"));
  const source = join(root, "source");
  const bare = join(root, "source.git");
  const git = (cwd: string, ...argv: string[]) => {
    const done = Bun.spawnSync(["git", ...argv], { cwd, env: process.env });
    if (done.exitCode !== 0) throw new Error(done.stderr.toString());
    return done.stdout.toString().trim();
  };
  git(root, "init", "--quiet", "-b", "main", source);
  writeFileSync(join(source, "README.md"), "one\n");
  git(source, "add", "-A");
  git(source, "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-qm", "one");
  const first = git(source, "rev-parse", "HEAD");
  writeFileSync(join(source, "README.md"), "two\n");
  git(source, "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-qam", "two");
  const second = git(source, "rev-parse", "HEAD");
  expect(second).not.toBe(first);

  expect(prepareBare(source, bare)).toBe(second);
  expect(git(bare, "rev-parse", "refs/heads/main")).toBe(second);
  expect(readFileSync(join(source, "README.md"), "utf8")).toBe("two\n");
});

const S = "a".repeat(40);
const OTHER = "b".repeat(40);

const caller = (uses: string, patrolRef?: string) =>
  [
    "jobs:",
    "  install:",
    "    uses: patrolworks/patrol/.github/workflows/install-linux.yml@" + uses,
    "    with:",
    "      cases: omnipatrol",
    "      patrol_repository: patrolworks/patrol",
    ...(patrolRef === undefined ? [] : [`      patrol_ref: ${patrolRef}`]),
  ].join("\n");

test("a caller's two revisions are read, and must be the module's lock revision", () => {
  expect(callerRefs(caller(S, S))).toEqual({ uses: S, patrolRef: S });
  expect(callerProblem(caller(S, S), S)).toBeNull();
  // The workflow from one commit and the install from another is a job that proves neither.
  expect(callerProblem(caller(S, OTHER), S)).toContain(`patrol_ref ${OTHER} is not the revision`);
  // A revision the public repository does not have is a 422 before any step: the lock is the one that exists.
  expect(callerProblem(caller(OTHER, OTHER), S)).toContain(
    `the caller's revision ${OTHER} is not the module's lock revision`,
  );
  expect(callerProblem(caller(S), S)).toBeNull();
  expect(callerProblem("jobs: {}\n", S)).toContain("names no revision");
});
