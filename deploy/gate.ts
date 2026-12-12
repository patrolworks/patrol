/**
 * Where a commit of main came from. Only a pull request that an operator merged with its required checks green is
 * installed, whether or not the branch is protected.
 */
export type GateApi = {
  pullsOf(sha: string): Promise<{ number: number; merge_commit_sha: string | null; head_sha: string }[]>;
  mergedBy(number: number): Promise<string | null>;
  checksOf(sha: string): Promise<{ name: string; conclusion: string | null }[]>;
};

/** Why not, or null. Squash merges: one commit of main for each pull request. */
export async function gate(
  commits: readonly string[],
  api: GateApi,
  operators: readonly string[],
  required: readonly string[],
): Promise<string | null> {
  const allowed = new Set(operators.map((name) => name.toLowerCase()));
  for (const sha of commits) {
    const short = sha.slice(0, 12);
    const pull = (await api.pullsOf(sha)).find((found) => found.merge_commit_sha === sha);
    const by = pull ? await api.mergedBy(pull.number) : null;
    if (!pull || !by) return `${short} did not come from a merged pull request`;
    if (!allowed.has(by.toLowerCase())) return `#${pull.number} was merged by ${by}, who is not an operator`;
    // CI ran on the head of the pull request.
    const checks = await api.checksOf(pull.head_sha);
    const missing = required.filter((name) => {
      const runs = checks.filter((check) => check.name === name);
      return !runs.length || runs.some((check) => check.conclusion !== "success");
    });
    if (missing.length) return `#${pull.number} was merged without a green ${missing.join(", ")}`;
  }
  return null;
}
