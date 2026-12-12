import { describe, expect, test } from "bun:test";
import { type DeployHost, deployModule } from "./deploy.ts";

const OLD = "1".repeat(40);
const ASKED = "2".repeat(40);
const MAIN = "3".repeat(40);

type World = {
  module?: DeployHost["module"];
  changed?: string[];
  installed?: string | null;
  contains?: Record<string, string[]>;
  refused?: string;
  busy?: boolean;
  fail?: Partial<Record<keyof DeployHost, number>>;
};

function host(world: World = {}) {
  const calls: string[] = [];
  const left = { ...world.fail };
  const step = (name: keyof DeployHost, line: string) => {
    calls.push(line);
    const times = left[name] ?? 0;
    if (times > 0) {
      left[name] = times - 1;
      throw new Error(`${name} broke`);
    }
  };
  const contains = world.contains ?? { [MAIN]: [ASKED, MAIN, OLD], [OLD]: [OLD] };
  const made: DeployHost = {
    module: world.module ?? "omnipatrol",
    installed: () => (world.installed === undefined ? OLD : world.installed),
    target: async () => MAIN,
    contains: async (of, sha) => contains[of]?.includes(sha) ?? false,
    commits: async () => [ASKED, MAIN],
    changed: async () => world.changed ?? ["packages/host/src/cli.ts"],
    gate: async () => world.refused ?? null,
    busy: async () => world.busy ?? false,
    prepare: async (sha) => step("prepare", `prepare ${sha[0]}`),
    drain: async (on) => step("drain", on ? "drain" : "undrain"),
    idle: async () => step("idle", "idle"),
    backup: async () => step("backup", "backup"),
    install: async (sha) => step("install", `install ${sha[0]}`),
    verify: async () => step("verify", "verify"),
    revert: async () => step("revert", "revert"),
    record: (sha) => step("record", `record ${sha[0]}`),
    markAttention: () => {},
  };
  return { calls, host: made };
}

const deploy = (h: DeployHost, confirm = false) => deployModule(h, { sha: ASKED, confirm });

describe("deploying one module", () => {
  test("installs its main in order: prepare, drain, backup, install, verify, record, undrain", async () => {
    const h = host();
    const done = await deploy(h.host);
    expect(done.code).toBe(0);
    expect(h.calls).toEqual(["prepare 3", "drain", "idle", "backup", "install 3", "verify", "record 3", "undrain"]);
    expect(done.message).toContain(`installed omnipatrol ${MAIN.slice(0, 12)}`);
    expect(done.message).toContain(ASKED.slice(0, 12));
  });

  test("what is already installed is only said", async () => {
    const h = host({ contains: { [OLD]: [OLD, ASKED], [MAIN]: [MAIN, ASKED, OLD] } });
    const done = await deploy(h.host);
    expect([done.code, h.calls]).toEqual([0, []]);
    expect(done.message).toContain("already installed");
  });

  test("a commit that is not in main, nothing installed yet, or a refused origin stop before anything", async () => {
    for (const world of [{ contains: { [MAIN]: [MAIN] } }, { installed: null }, { refused: "merged by mallory" }]) {
      const h = host(world);
      expect((await deploy(h.host)).code).toBe(1);
      expect(h.calls).toEqual([]);
    }
  });

  test("an uninstalled module points to its installer", async () => {
    const h = host({ module: "contextpatrol", installed: null });
    expect(await deploy(h.host)).toEqual({
      code: 1,
      message: "contextpatrol is not installed: run deploy.sh install contextpatrol first",
    });
    expect(h.calls).toEqual([]);
  });

  test("a risky change waits for confirm", async () => {
    const world = { module: "patrol", changed: ["deploy/runner.ts"] } as const;
    const asked = host({ ...world, changed: [...world.changed] });
    const first = await deploy(asked.host);
    expect([first.code, asked.calls]).toEqual([3, []]);
    expect(first.message).toContain("deploy service");
    const confirmed = host({ ...world, changed: [...world.changed] });
    expect((await deploy(confirmed.host, true)).code).toBe(0);
  });

  test("a version that does not pass is replaced by the one before", async () => {
    const h = host({ fail: { verify: 1 } });
    const done = await deploy(h.host);
    expect(done.code).toBe(1);
    expect(h.calls.slice(4)).toEqual(["install 3", "verify", "revert", "verify", "undrain"]);
    expect(done.message).toContain("verify broke");
    expect(done.message).toContain(`back on ${OLD.slice(0, 12)}`);
  });

  test("when going back fails too it says the installation is partly installed", async () => {
    const h = host({ fail: { install: 1, revert: 1 } });
    const done = await deploy(h.host);
    expect(done.code).toBe(1);
    expect(done.message).toContain("partly installed");
    expect(h.calls.at(-1)).toBe("undrain");
  });

  test("a failure before installing changes nothing, and draining is always undone", async () => {
    for (const step of ["idle", "backup"] as const) {
      const h = host({ fail: { [step]: 1 } });
      expect((await deploy(h.host)).code).toBe(1);
      expect(h.calls).not.toContain("install 3");
      expect(h.calls.at(-1)).toBe("undrain");
    }
    const early = host({ fail: { prepare: 1 } });
    expect((await deploy(early.host)).code).toBe(1);
    expect(early.calls).toEqual(["prepare 3"]);
  });
});

test("a drain failure still resumes and a failed resume preserves the original error", async () => {
  const h = host({ fail: { drain: 2 } });
  const result = await deploy(h.host);
  expect(result.code).toBe(1);
  expect(result.message).toContain("drain broke");
  expect(result.message).toContain("attention: drained");
  expect(h.calls).toEqual(["prepare 3", "drain", "undrain"]);
});

test("a failed resume records attention without hiding the update failure", async () => {
  const h = host({ fail: { install: 1 } });
  h.host.drain = async (on) => {
    if (!on) throw new Error("off failed");
  };
  let attention = "";
  h.host.markAttention = (value) => {
    attention = value;
  };
  const result = await deploy(h.host);
  expect(result.message).toContain("install broke");
  expect(result.message).toContain("attention: drained");
  expect(attention).toBe("drained");
});
