/** The deploy of one module, over a `DeployHost` so that every path can be tried without a machine. */
import { type Module, risks } from "./plan.ts";

export type DeployHost = {
  module: Module;
  /** The commit that runs now; null before the first install. */
  installed(): string | null;
  /** Fetch, and the head of main. */
  target(): Promise<string>;
  /** Whether `sha` is `of` or one of its ancestors. */
  contains(of: string, sha: string): Promise<boolean>;
  commits(from: string, to: string): Promise<string[]>;
  changed(from: string, to: string): Promise<string[]>;
  /** Why those commits may not be installed, or null. */
  gate(commits: string[]): Promise<string | null>;
  busy(): Promise<boolean>;
  /** A version of its own for `sha`, with dependencies and checks. Nothing that runs is touched. */
  prepare(sha: string): Promise<void>;
  drain(on: boolean): Promise<void>;
  /** Returns when no execution is active; throws if that never comes. */
  idle(): Promise<void>;
  backup(): Promise<void>;
  install(sha: string): Promise<void>;
  verify(): Promise<void>;
  /** Back to what ran before `install`. */
  revert(): Promise<void>;
  record(sha: string): void;
  markAttention(value: "drained"): void;
};

export type Outcome = { code: 0 | 1 | 3; message: string };

const short = (sha: string) => sha.slice(0, 12);

export async function deployModule(host: DeployHost, asked: { sha: string; confirm: boolean }): Promise<Outcome> {
  const stop = (message: string, code: 0 | 1 | 3 = 1): Outcome => ({ code, message });
  const { module } = host;
  const before = host.installed();
  if (!before) {
    return stop(`${module} is not installed: run deploy.sh install ${module} first`);
  }
  const target = await host.target();
  if (await host.contains(before, asked.sha))
    return stop(`${short(asked.sha)} is already installed (${module} runs ${short(before)})`, 0);
  if (!(await host.contains(target, asked.sha))) return stop(`${short(asked.sha)} is not in main`);

  const commits = await host.commits(before, target);
  const refused = await host.gate(commits);
  if (refused) return stop(`not installed: ${refused}`);
  const list = `commits: ${commits.map(short).join(" ")}`;
  const reasons = risks(module, await host.changed(before, target), await host.busy());
  if (reasons.length && !asked.confirm) return stop(`${reasons.join("\n")}\n${list}`, 3);

  try {
    await host.prepare(target);
  } catch (error) {
    return stop(`preparing ${short(target)} failed, nothing changed: ${(error as Error).message}`);
  }

  let outcome: Outcome;
  try {
    await host.drain(true);
    try {
      await host.idle();
      await host.backup();
    } catch (error) {
      return await finish(stop(`nothing changed: ${(error as Error).message}`));
    }
    try {
      await host.install(target);
      await host.verify();
    } catch (error) {
      const why = (error as Error).message;
      try {
        await host.revert();
        await host.verify();
      } catch (again) {
        return await finish(
          stop(
            `${why}\ngoing back failed too: ${(again as Error).message}\n${module} is partly installed: check it now.`,
          ),
        );
      }
      return await finish(stop(`${why}\nback on ${short(before)}`));
    }
    host.record(target);
    outcome = stop(`installed ${module} ${short(target)} (was ${short(before)})\n${list}`, 0);
  } catch (error) {
    outcome = stop(`nothing changed: ${(error as Error).message}`);
  }
  return finish(outcome);

  async function finish(result: Outcome): Promise<Outcome> {
    try {
      await host.drain(false);
      return result;
    } catch (error) {
      let recording = "";
      try {
        host.markAttention("drained");
      } catch (failure) {
        recording = `; status could not be saved: ${failure instanceof Error ? failure.message : String(failure)}`;
      }
      return stop(`${result.message}\nattention: drained (${(error as Error).message})${recording}`);
    }
  }
}
