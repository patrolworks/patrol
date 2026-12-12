/** The executors and managers the install-e2e tests answer with: no test of this folder needs a container or a unit. */
import type { Unit } from "../../deploy/platform/manager.ts";
import type { Exec, ExecResult } from "./exec.ts";

export type Answer = { code?: number; out?: string; err?: string };

export type FakeExec = Exec & { calls: string[][]; envs: (Record<string, string> | undefined)[] };

/** An executor that answers by the joined command line, and remembers every command and environment that was asked. */
export function fakeExec(answers: Record<string, Answer>, fallback?: Answer): FakeExec {
  const calls: string[][] = [];
  const envs: (Record<string, string> | undefined)[] = [];
  const exec = (async (argv: readonly string[], options?: { env?: Record<string, string> }): Promise<ExecResult> => {
    calls.push([...argv]);
    envs.push(options?.env);
    const answer = answers[argv.join(" ")] ?? fallback;
    if (answer === undefined) return { code: 127, out: "", err: `not found: ${argv[0] ?? ""}` };
    return { code: answer.code ?? 0, out: answer.out ?? "", err: answer.err ?? "" };
  }) as FakeExec;
  exec.calls = calls;
  exec.envs = envs;
  return exec;
}

/** One unit of the proof, as the tests describe it without starting anything. */
export function unitOf(dir: string): Unit {
  return {
    name: "install-e2e-unit",
    command: "/bin/sh",
    args: ["-c", "true"],
    env: {},
    workdir: dir,
    keepAlive: false,
    runAtLoad: true,
    logs: `${dir}/unit.log`,
  };
}
