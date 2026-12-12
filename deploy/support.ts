/** A machine for the tests: real files in a throwaway home, and an `exec` that only records. */

import { mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { layout } from "./layout.ts";
import type { Exec, MachineDeps } from "./machine.ts";
import type { Module } from "./plan.ts";
import { launchdView } from "./platform/fake-launchd.ts";

export const OLD = "1".repeat(40);
export const NEW = "2".repeat(40);

export type Answer = (line: string) => { code?: number; out?: string; err?: string } | undefined;

/** A manifest read as the test wants to change it: the example, and the fields a test overrides. */
export type FakeManifest = Record<string, unknown> & { listen: { port: number } };

export function fakeMachine(answers: Answer = () => undefined, adjust?: (manifest: FakeManifest) => void) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "patrol-machine-")));
  const at = layout(home);
  const calls: { line: string; env: Record<string, string> }[] = [];
  const launchd = launchdView();
  const exec: Exec = async (argv, options) => {
    const cwd = options?.cwd ? ` (${options.cwd.replace(home, "~")})` : "";
    const line = argv.join(" ").replaceAll(home, "~") + cwd;
    calls.push({ line, env: options?.env ?? {} });
    // A dump leaves its file in the folder the database container shares, as `pg_dump` does.
    const dump = /--file \/backups\/(\S+)/.exec(line)?.[1];
    if (dump) {
      mkdirSync(at.backups, { recursive: true });
      writeFileSync(join(at.backups, dump), "dump");
    }
    // A clone leaves a tree behind.
    if (argv[0] === "git" && argv[1] === "clone") mkdirSync(argv.at(-1) as string, { recursive: true });
    if (argv[0] === "git" && argv[1] === "-C" && argv[3] === "checkout") {
      const tree = argv[2] ?? "";
      const id = tree.split("/").at(-2) ?? "example";
      const fixture = JSON.parse(
        readFileSync(join(import.meta.dir, "../contract/module/example.json"), "utf8"),
      ) as FakeManifest;
      fixture.id = id;
      fixture.config = `${id}.yaml`;
      delete fixture.offers;
      fixture.listen.port = 10000 + [...id].reduce((sum, c) => sum + c.charCodeAt(0), 0);
      adjust?.(fixture);
      writeFileSync(join(tree, "patrol.module.json"), JSON.stringify(fixture));
    }
    const known = launchd(argv);
    if (known) return known;
    const given = answers(line);
    if (given !== undefined) return { code: given.code ?? 0, out: given.out ?? "", err: given.err ?? "" };
    if (/^(container|docker) (inspect |(?:network|volume) inspect )/.test(line))
      return { code: 1, out: "", err: "not found" };
    return { code: 0, out: "", err: "" };
  };
  mkdirSync(at.configDir, { recursive: true });
  writeFileSync(at.config, fakePatrolConfig());
  const deps: MachineDeps = {
    layout: at,
    installHead: true,
    exec,
    gitEnv: async () => ({ GIT_CONFIG_VALUE_0: "secret-header" }),
    // No test waits for a retry: the pauses of a refused read are the machine's, not the test's.
    sleep: async () => {},
    matrix: () => null,
    gate: async () => null,
    portInUse: async () => false,
    uid: 501,
    platform: "darwin",
  };
  /** `module` installed at `sha`, as an install leaves it. */
  const installed = (module: Module, sha: string, previous: string | null = null) => {
    const tree = join(at.releases, module, sha);
    mkdirSync(tree, { recursive: true });
    mkdirSync(dirname(at.current(module)), { recursive: true });
    symlinkSync(tree, at.current(module));
    mkdirSync(dirname(at.installed(module)), { recursive: true });
    writeFileSync(
      at.installed(module),
      JSON.stringify({ sha, previous, ...(module === "patrol" ? {} : { url: "http://127.0.0.1:3100" }) }),
    );
  };
  const release = (module: Module, sha: string) => join(at.releases, module, sha);
  return { home, at, deps, installed, release, calls, lines: () => calls.map((c) => c.line) };
}

/** A valid operator configuration for a disposable test home. */
export function fakePatrolConfig(extra = ""): string {
  return `version: 1\ninstance: example-host\ngithub: { owner: acme }\ndeploy: { operators: [alice], required_checks: [test] }\nrepositories:\n  acme/sample: { operators: [alice], required_checks: [test] }\nmodules: {}\n${extra}`;
}
