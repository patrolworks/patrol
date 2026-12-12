/** The subprocess port of the install-e2e scripts: a minimal environment, a deadline, and one shape everywhere. */
export type ExecResult = { code: number; out: string; err: string };
export type ExecOptions = { cwd?: string; env?: Record<string, string>; timeoutMs?: number };
export type Exec = (argv: readonly string[], options?: ExecOptions) => Promise<ExecResult>;

/** An image build and an install are slow; one that hangs must not hold the job past its own timeout. */
export const COMMAND_TIMEOUT_MS = 45 * 60 * 1000;

/** The runner's own executor: the caller names the whole environment, and nothing of this process leaks into a command. */
export function machineExec(base: Record<string, string>): Exec {
  return async (argv, options = {}) => {
    try {
      const child = Bun.spawn([...argv], {
        ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
        env: { ...base, ...options.env },
        timeout: options.timeoutMs ?? COMMAND_TIMEOUT_MS,
      });
      const [out, err, code] = await Promise.all([
        new Response(child.stdout).text(),
        new Response(child.stderr).text(),
        child.exited,
      ]);
      return { code, out, err };
    } catch (error) {
      // A binary that is not there is an answer of its own: a proof reports it, and does not fall over.
      return { code: 127, out: "", err: error instanceof Error ? error.message : String(error) };
    }
  };
}

/** The last non-empty line of a failure, so a log stays readable and still carries the reason. */
export function why(result: ExecResult): string {
  const last = (text: string): string | undefined => {
    const lines = text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== "");
    return lines[lines.length - 1];
  };
  // What a command says when it refuses is on the error stream; its answer, when it has one, is not the reason.
  const reason = last(result.err) ?? last(result.out);
  return (reason ?? `exit ${result.code}`).slice(0, 200);
}

/** One command that has to work; the message says what was run and why it stopped. */
export async function must(exec: Exec, argv: readonly string[], options?: ExecOptions): Promise<string> {
  const result = await exec(argv, options);
  if (result.code !== 0) throw new Error(`${argv.join(" ")} failed: ${why(result)}`);
  return result.out;
}

/** The first line of an answer without its whitespace: a version, a state, a commit. */
export function firstLine(value: string): string {
  return (value.trim().split(/\r?\n/)[0] ?? "").trim();
}
