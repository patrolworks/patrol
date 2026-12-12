/**
 * `patrol setup`: the seven steps in order, each one skipped when it is done. A check asks nothing and changes
 * nothing; a run without a terminal asks nothing either; a run with one never asks twice for the same thing.
 */
import { expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ModuleManifest } from "../contract/module/manifest.ts";
import { parseConfig } from "./config.ts";
import { prerequisites } from "./prereq.ts";
import { type Interactive, type Prompt, setup } from "./setup.ts";
import { fakeMachine, NEW } from "./support.ts";

const example = JSON.parse(readFileSync("contract/module/example.json", "utf8")) as ModuleManifest;

/** A prompt that fails the test the moment the setup asks anything. */
const silent: Prompt = async (question) => {
  throw new Error(`the setup asked: ${question}`);
};

/** A prompt over a written script, which records what it was asked. */
function scripted(answers: string[]) {
  const asked: string[] = [];
  const prompt: Prompt = async (question) => {
    asked.push(question);
    const answer = answers.shift();
    if (answer === undefined) throw new Error(`no answer left for: ${question}`);
    return answer;
  };
  return { asked, prompt };
}

/**
 * A machine an installation can start from: the configuration of the family's tests, the GitHub App already in its
 * secrets file and a first user of the shell, so a test only has to say what the step it is about is missing.
 */
function machine(answers: Parameters<typeof fakeMachine>[0] = () => undefined) {
  const m = fakeMachine((line) => answers(line) ?? (line.includes("user list") ? { out: USERS } : undefined));
  const key = join(m.home, "app-key.pem");
  writeFileSync(key, "the private key of a test\n", { mode: 0o600 });
  writeFileSync(m.at.secrets, `PATROL_APP_ID=1111\nPATROL_APP_KEY_FILE=${key}\nPATROL_APP_INSTALLATION=2222\n`, {
    mode: 0o600,
  });
  return m;
}

/** What an installation is: a clone, a checkout, a dependency, a user. None of it is what a check may do. */
const CHANGES = /clone|checkout|user add|bun install/;

/** One installed module of the family, carrying the contract's example manifest under its own id. */
function installedModule(m: ReturnType<typeof fakeMachine>, id: string): string {
  m.installed(id, NEW);
  const tree = m.release(id, NEW);
  writeFileSync(join(tree, "patrol.module.json"), JSON.stringify({ ...example, id, config: `${id}.yaml` }));
  return tree;
}

const doctorOk = async () => ({ lines: ["ok shell.login", "ok shell.modules"], code: 0 });
const USERS = "alice\toperator\tenabled\n";

test("--check of a public installation asks nothing, changes nothing and lists what is missing", async () => {
  const m = fakeMachine();
  const run = await setup(m.deps, { check: true, tty: false, prompt: silent });
  expect(run.code).toBe(1);
  // No secrets file and no App: a public installation, which is missing no App and reads anonymously.
  expect(run.pending.map((entry) => [entry.id, entry.blocking])).toEqual([["install:patrol", true]]);
  expect(run.pending.every((entry) => entry.how === "patrol setup")).toBe(true);
  expect(run.lines).toContain(
    "  no GitHub App: the public repositories are read anonymously; a card or a private repository needs one",
  );
  // A check runs the verification of every step, so the list is all of what is missing, not only the first thing.
  expect(run.lines.filter((line) => line.startsWith("FAIL"))).toEqual(["FAIL install: Install patrol"]);
  // Nothing was installed, asked of a container, or written: a check only reads.
  expect(m.lines().filter((line) => CHANGES.test(line))).toEqual([]);
});

test("without a terminal and without --check the same list comes back with the code that says so", async () => {
  const m = fakeMachine();
  const run = await setup(m.deps, { tty: false, prompt: silent });
  expect(run.code).toBe(2);
  expect(run.pending.map((entry) => entry.id)).toEqual(["install:patrol"]);
  expect(m.lines().filter((line) => CHANGES.test(line))).toEqual([]);
});

test("half a GitHub App is blocking, and the list names the key that is missing", async () => {
  const m = machine();
  // The private key is where it says; only the installation number was never written.
  const key = join(m.home, "app-key.pem");
  writeFileSync(m.at.secrets, `PATROL_APP_ID=1111\nPATROL_APP_KEY_FILE=${key}\n`, { mode: 0o600 });
  const run = await setup(m.deps, { check: true, tty: false, prompt: silent });
  expect(run.code).toBe(1);
  expect(run.pending.map((entry) => [entry.id, entry.blocking])).toEqual([
    ["github-app", true],
    ["install:patrol", true],
  ]);
  expect(run.lines).toContain(
    `FAIL github-app: the GitHub App is incomplete (missing: PATROL_APP_INSTALLATION): write all three keys, or none of them for a public installation that reads anonymously, in ${m.at.secrets}`,
  );
  // And the key file an App names has to be a key that is there.
  writeFileSync(
    m.at.secrets,
    `PATROL_APP_ID=1111\nPATROL_APP_KEY_FILE=${join(m.home, "gone.pem")}\nPATROL_APP_INSTALLATION=2222\n`,
    {
      mode: 0o600,
    },
  );
  const gone = await setup(m.deps, { check: true, tty: false, prompt: silent });
  expect(gone.pending.map((entry) => entry.id)).toContain("github-app");
  expect(gone.lines.join("\n")).toContain("the private key of the GitHub App is not at");
});

test("a port another process holds stops a run before anything is asked", async () => {
  const busy = (deps: Parameters<typeof prerequisites>[0], config: Parameters<typeof prerequisites>[1]) =>
    prerequisites(deps, config, { portInUse: async (port) => port === 5432 });
  const checked = fakeMachine();
  const list = await setup(checked.deps, { check: true, tty: false, prompt: silent, prerequisites: busy });
  expect(list.pending.map((entry) => entry.id)).toContain("port:postgres");
  // A port conflict is not something setup can clear: the item says what does.
  expect(list.pending.find((entry) => entry.id === "port:postgres")?.how).toBe(
    "set postgres.port in patrol.yaml to a free port, or stop what holds 5432",
  );

  const m = machine();
  const stopped = await setup(m.deps, { tty: true, prompt: silent, prerequisites: busy });
  expect(stopped.code).toBe(1);
  // A run stops at the first step it cannot do: nothing after it is even looked at.
  expect(stopped.pending.map((entry) => entry.id)).toEqual(["port:postgres"]);
  expect(stopped.lines.at(-1)).toContain("another process holds 127.0.0.1:5432");
  expect(m.lines().filter((line) => CHANGES.test(line))).toEqual([]);
});

test("a run with a terminal does what is missing, and a second one asks nothing", async () => {
  let users = "";
  const m = machine((line) => (line.includes("user list") ? { out: users } : undefined));
  const run: string[] = [];
  const interactive: Interactive = async (command) => {
    run.push(command);
    users = USERS;
    return 0;
  };
  const ask = scripted(["alice", "operator"]);
  const first = await setup(m.deps, {
    tty: true,
    prompt: ask.prompt,
    interactive,
    bun: "/usr/bin/bun",
    install: async (deps, bun, requested) => {
      expect([bun, requested]).toEqual(["/usr/bin/bun", []]);
      m.installed("patrol", NEW);
      expect(deps.layout.config).toBe(m.at.config);
    },
    doctor: doctorOk,
  });
  expect(first.code).toBe(0);
  expect(first.pending).toEqual([]);
  // Only the first user is asked: the configuration and the App were already there.
  expect(ask.asked).toEqual(["The name of the first user of the shell", "Its role (operator or viewer)"]);
  expect(run).toEqual([`bun ${join(m.at.current("patrol"), "apps/shell/src/cli.ts")} user add alice operator`]);
  expect(first.lines.filter((line) => line.startsWith("ok"))).toEqual([
    "ok prerequisites",
    "ok patrol.yaml",
    "ok github-app",
    "ok install",
    "ok first user",
    "ok modules",
    "ok doctor",
  ]);

  // Resumable: everything is done, so a second run asks nothing and runs nothing.
  run.length = 0;
  const second = await setup(m.deps, { tty: true, prompt: silent, interactive, doctor: doctorOk });
  expect(second.code).toBe(0);
  expect(second.pending).toEqual([]);
  expect(run).toEqual([]);
});

test("the first user is the shell's CLI's business, and the password never reaches the deploy", async () => {
  let users = "";
  const m = machine((line) => (line.includes("user list") ? { out: users } : undefined));
  m.installed("patrol", NEW);
  const commands: { command: string; cwd: string; env: Record<string, string> }[] = [];
  const run = await setup(m.deps, {
    tty: true,
    prompt: scripted(["alice", "viewer"]).prompt,
    interactive: async (command, cwd, env) => {
      commands.push({ command, cwd, env });
      users = "alice\tviewer\tenabled\n";
      return 0;
    },
    doctor: doctorOk,
  });
  expect(run.code).toBe(0);
  const [added] = commands;
  expect(added?.command.endsWith("apps/shell/src/cli.ts user add alice viewer")).toBe(true);
  expect(added?.cwd).toBe(m.at.current("patrol"));
  // The CLI asks for the password itself, on this terminal: no argument, no environment and no line carries one.
  expect(added?.command.toLowerCase()).not.toContain("password");
  expect(added?.env).toEqual({});
  expect(m.lines().join("\n").toLowerCase()).not.toContain("password");
  expect(run.lines.join("\n").toLowerCase()).not.toContain("password");
});

test("a user name the shell would refuse is refused here first", async () => {
  const m = machine((line) => (line.includes("user list") ? { out: "" } : undefined));
  m.installed("patrol", NEW);
  const run = await setup(m.deps, {
    tty: true,
    prompt: scripted(["alice; rm -rf /", "operator"]).prompt,
    interactive: async () => 0,
    doctor: doctorOk,
  });
  expect(run.code).toBe(1);
  expect(run.pending.map((entry) => entry.id)).toEqual(["setup:first user"]);
  expect(run.pending[0]?.title).toContain("a user name takes");
  // Nothing reached the shell: the name never became an argument.
  expect(m.lines().some((line) => line.includes("user add"))).toBe(false);
});

test("a module that says something is missing gets its own setup run, at the address it was given", async () => {
  let signedIn = false;
  const m = machine((line) =>
    line.startsWith("sh -c bun run pending")
      ? signedIn
        ? { out: "" }
        : {
            out: `${JSON.stringify({
              id: "harness:codex",
              title: "Sign in to Codex",
              how: "the module's own setup",
              blocking: true,
            })}\n`,
          }
      : undefined,
  );
  m.installed("patrol", NEW);
  installedModule(m, "omnipatrol");
  const runs: { command: string; cwd: string; env: Record<string, string> }[] = [];
  const run = await setup(m.deps, {
    tty: true,
    prompt: silent,
    interactive: async (command, cwd, env) => {
      runs.push({ command, cwd, env });
      signedIn = true;
      return 0;
    },
    doctor: doctorOk,
  });
  expect(run.code).toBe(0);
  expect(run.pending).toEqual([]);
  expect(runs).toEqual([
    {
      command: "bun run setup",
      // The setup of a module runs in what is live, which is the link the install pointed at.
      cwd: m.at.current("omnipatrol"),
      env: { PATROL_OMNIPATROL_HOST: "127.0.0.1", PATROL_OMNIPATROL_PORT: "3100" },
    },
  ]);
});

test("a module's own report of what is missing reaches the list of --check untouched", async () => {
  const m = machine((line) =>
    line.startsWith("sh -c bun run pending")
      ? {
          out: `${JSON.stringify({ id: "tool:ocr", title: "Install ocr", how: "the module's setup", blocking: false })}\n`,
        }
      : undefined,
  );
  m.installed("patrol", NEW);
  installedModule(m, "omnipatrol");
  const run = await setup(m.deps, { check: true, tty: false, prompt: silent, doctor: doctorOk });
  expect(run.pending).toEqual([{ id: "tool:ocr", title: "Install ocr", how: "the module's setup", blocking: false }]);
  // Nothing blocking: an installation that only misses an optional tool is a success.
  expect(run.code).toBe(0);
});

test("a doctor that fails is one item of the list, with the lines it printed", async () => {
  const m = machine();
  m.installed("patrol", NEW);
  const run = await setup(m.deps, {
    check: true,
    tty: false,
    prompt: silent,
    doctor: async () => ({
      lines: ["ok omnipatrol.health", "FAIL shell.login: the shell does not answer"],
      code: 1,
    }),
  });
  expect(run.code).toBe(1);
  expect(run.pending).toEqual([
    { id: "doctor", title: "1 of the installation's checks failed", how: "deploy.sh doctor", blocking: true },
  ]);
  expect(run.lines).toContain("  FAIL shell.login: the shell does not answer");
});

test("the patrol.yaml it writes is one the contract accepts, private, with what was answered", async () => {
  let users = "";
  const m = machine((line) => (line.includes("user list") ? { out: users } : undefined));
  rmSync(m.at.config);
  const ask = scripted([
    "example-host", // the name of the installation
    "acme", // the GitHub owner
    "", // the operator: Enter takes the owner
    "test; lint", // the checks that must be green
    "acme/web", // a repository
    "", // and no other
    "tracepatrol", // the modules to install
    "alice", // the first user of the shell
    "operator", // and its role
  ]);
  const run = await setup(m.deps, {
    tty: true,
    prompt: ask.prompt,
    interactive: async () => {
      users = USERS;
      return 0;
    },
    install: async (deps, bun, requested) => {
      expect(requested).toEqual(["tracepatrol"]);
      m.installed("patrol", NEW);
      for (const id of requested) m.installed(id, NEW);
      expect(deps.layout.config).toBe(m.at.config);
      expect(bun).not.toBe("");
    },
    doctor: doctorOk,
  });
  expect(run.pending).toEqual([]);
  expect(run.code).toBe(0);
  const written = parseConfig(readFileSync(m.at.config, "utf8"), m.home).patrol;
  expect(written.instance).toBe("example-host");
  expect(written.github).toEqual({ owner: "acme", app_login: null, project: null });
  expect(written.deploy).toEqual({ operators: ["acme"], required_checks: ["test", "lint"] });
  expect(written.repositories).toEqual({ "acme/web": { operators: ["acme"], required_checks: [] } });
  expect(Object.keys(written.modules)).toEqual(["tracepatrol"]);
  expect(statSync(m.at.config).mode & 0o777).toBe(0o600);
});

test("Enter at the checks question takes the patrol branch checks as the default", async () => {
  let users = "";
  const m = machine((line) => (line.includes("user list") ? { out: users } : undefined));
  rmSync(m.at.config);
  const ask = scripted([
    "example-host", // the name of the installation
    "acme", // the GitHub owner
    "", // the operator: Enter takes the owner
    "", // the checks: Enter takes the default patrol branch checks
    "acme/web", // a repository
    "", // and no other
    "", // no modules
    "alice", // the first user of the shell
    "operator", // and its role
  ]);
  const run = await setup(m.deps, {
    tty: true,
    prompt: ask.prompt,
    interactive: async () => {
      users = USERS;
      return 0;
    },
    install: async (_deps, _bun, requested) => {
      expect(requested).toEqual([]);
      m.installed("patrol", NEW);
    },
    doctor: doctorOk,
  });
  expect(run.pending).toEqual([]);
  expect(run.code).toBe(0);
  const written = parseConfig(readFileSync(m.at.config, "utf8"), m.home).patrol;
  const branchChecks = [
    "test (shard 1, ubuntu-24.04)",
    "test (shard 1, ubuntu-24.04-arm)",
    "test (shard 2, ubuntu-24.04)",
    "test (shard 2, ubuntu-24.04-arm)",
    "hostile-host",
  ];
  expect(written.deploy.required_checks).toEqual(branchChecks);
  // The default checks are the deploy repository's own CI; an operator repository starts with none required.
  expect(written.repositories).toEqual({ "acme/web": { operators: ["acme"], required_checks: [] } });
});

test("an answer the contract refuses writes nothing", async () => {
  const m = machine();
  rmSync(m.at.config);
  const run = await setup(m.deps, {
    tty: true,
    prompt: scripted(["Not An Instance", "acme", "", "", "acme/web", "", ""]).prompt,
    interactive: async () => 0,
  });
  expect(run.code).toBe(1);
  expect(run.pending.map((entry) => entry.id)).toEqual(["setup:patrol.yaml"]);
  expect(run.pending[0]?.title).toContain("instance");
  expect(existsSync(m.at.config)).toBe(false);
});

/**
 * `deploy.sh setup` end to end, in a home of its own: the routing of the wrapper and of `main.ts` together, with
 * nothing of this machine's installation in reach.
 */
async function command(args: string[]): Promise<{ code: number; out: string; err: string }> {
  const home = mkdtempSync(join(tmpdir(), "patrol-setup-cli-"));
  try {
    const child = Bun.spawn(["bun", "deploy/main.ts", ...args], {
      cwd: join(import.meta.dir, ".."),
      env: { HOME: home, USER: "test", PATH: process.env.PATH ?? "/usr/bin:/bin" },
      stdout: "pipe",
      stderr: "pipe",
    });
    const [out, err] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text()]);
    return { code: await child.exited, out, err };
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

test("the declared command runs the check end to end, and refuses a flag of its own", async () => {
  const run = await command(["setup", "--check"]);
  expect(run.code).toBe(1);
  expect(run.err).toBe("");
  // An empty home: the configuration and the GitHub App are what it says are missing, and the steps that need the
  // configuration say they are waiting for it instead of passing.
  expect(run.out).toContain("config:patrol.yaml");
  expect(run.out).toContain("github-app");
  expect(run.out).toContain("-- install: after patrol.yaml");
  expect(run.out).toContain("-- doctor: after the install");
  const refused = await command(["setup", "--nope"]);
  expect(refused.code).toBe(1);
  expect(refused.out).toContain("usage: deploy.sh");
  expect(refused.out).toContain("setup [--check]");
}, 60000);
