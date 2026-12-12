/**
 * Whether the suite of a tree was already proved by the `check` job of this run. The answer is fail-closed: only a
 * release lane, on GitHub Actions, with a non-empty proven tree that this checkout really carries, skips the check.
 * Everything else — a missing variable, another tree, an error from git — runs it.
 */
import type { Exec } from "./machine.ts";
import { treeOf } from "./machine.ts";

export type CheckEnvironment = Record<string, string | undefined>;

/** The claims a run makes about the check, read from its environment and nothing else. */
export function provenClaim(env: CheckEnvironment): { claimed: false } | { claimed: true; tree: string } {
  const tree = (env.PATROL_CHECK_PROVEN_TREE ?? "").trim();
  if (env.GITHUB_ACTIONS !== "true") return { claimed: false };
  if (env.PATROL_LINUX_RELEASE !== "1") return { claimed: false };
  if (tree === "") return { claimed: false };
  return { claimed: true, tree };
}

/**
 * The decision for one checkout: the tree it carries is the tree the check job proved. A claim that cannot be verified
 * is not a claim — the check runs.
 */
export async function checkProven(exec: Exec, tree: string, env: CheckEnvironment = process.env): Promise<boolean> {
  const claim = provenClaim(env);
  if (!claim.claimed) return false;
  try {
    const carried = await treeOf(exec, tree);
    return carried !== "" && carried === claim.tree;
  } catch {
    return false;
  }
}
