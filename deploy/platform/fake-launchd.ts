/** What launchd knows, for the tests whose `exec` only records: a unit that was booted out is unknown until bootstrapped again. */
export function launchdView(): (argv: readonly string[]) => { code: number; out: string; err: string } | undefined {
  const bootedOut = new Set<string>();
  return (argv) => {
    if (argv[0] !== "launchctl") return undefined;
    if (argv[1] === "bootout") bootedOut.add(argv[2] ?? "");
    if (argv[1] === "bootstrap") {
      const label = (argv[3] ?? "").split("/").at(-1)?.replace(".plist", "");
      bootedOut.delete(`${argv[2]}/${label}`);
    }
    if (argv[1] === "print" && bootedOut.has(argv[2] ?? "")) return { code: 113, out: "", err: "" };
    return undefined;
  };
}
