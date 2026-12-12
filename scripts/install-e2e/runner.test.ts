import { expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hostForeground } from "../../deploy/platform/foreground.ts";
import { platformManager, proveRunner, recordingExec } from "./runner.ts";
import { fakeExec } from "./testing.ts";
import { probeUnit } from "./unit.ts";

/** A runner that has what an install needs: an engine that answers, and the two tools every step uses. */
const ANSWERS = {
  "docker inspect patrol-install-e2e-probe": { code: 1, err: "Error: No such object: patrol-install-e2e-probe\n" },
  "bun --version": { out: "1.4.0\n" },
  "git --version": { out: "git version 2.54.0\n" },
};

/** A manager that really starts the unit's own command, so the marker appears as it does on the runner. */
function workingManager(dir: string) {
  return hostForeground(dir);
}

test("the deploy's manager is the one the runner earns when it brings a unit up", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-runner-"));
  try {
    const asked: string[] = [];
    const lines: string[] = [];
    const report = await proveRunner({
      exec: fakeExec(ANSWERS),
      user: "runner",
      uid: 1001,
      platform: "linux",
      dir,
      home: dir,
      log: (line) => lines.push(line),
      manager: (choice) => {
        asked.push(choice);
        return workingManager(dir);
      },
    });
    expect(report.manager).toBe("platform");
    expect(report.unit).toEqual({ ok: true, detail: "unit install-e2e-probe active" });
    expect(asked).toEqual(["platform"]);
    expect(lines).toEqual([
      "ok engine docker answers as docker",
      "ok tools bun 1.4.0, git git version 2.54.0",
      "ok service-manager platform (unit install-e2e-probe active)",
    ]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a runner whose user manager takes no unit falls back to the supervised processes of the job", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-runner-"));
  try {
    const asked: string[] = [];
    const lines: string[] = [];
    const report = await proveRunner({
      exec: fakeExec(ANSWERS),
      user: "runner",
      uid: 1001,
      platform: "linux",
      dir,
      home: dir,
      log: (line) => lines.push(line),
      manager: (choice) => {
        asked.push(choice);
        if (choice === "foreground") return workingManager(dir);
        return { ...workingManager(dir), install: async () => Promise.reject(new Error("no user manager")) };
      },
    });
    expect(report.manager).toBe("foreground");
    expect(report.unit.ok).toBe(true);
    expect(asked).toEqual(["platform", "foreground"]);
    expect(lines).toContain("fallback service-manager foreground: no user manager");
    expect(lines).toContain("ok service-manager foreground (unit install-e2e-probe active)");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a recorder keeps the first command that failed and what it answered", async () => {
  const recorder = recordingExec(
    fakeExec({
      "install-e2e-probe --probe": { code: 1, err: "no user manager here\n" },
      "install-e2e-probe --clean-up": { code: 1, err: "and nothing to clean up\n" },
    }),
  );
  expect(recorder.last()).toBe("");
  await recorder.exec(["install-e2e-probe", "--probe"]);
  await recorder.exec(["install-e2e-probe", "--clean-up"]);
  expect(recorder.last()).toBe("install-e2e-probe --probe: no user manager here");
});

test("a fallback says which command the deploy's adapter could not run, and what it answered", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-runner-"));
  try {
    const lines: string[] = [];
    const exec = fakeExec({
      ...ANSWERS,
      "install-e2e-probe --probe": { code: 1, err: "no user manager here\n" },
    });
    const report = await proveRunner({
      exec,
      user: "runner",
      uid: 1001,
      platform: "linux",
      dir,
      home: dir,
      log: (line) => lines.push(line),
      manager: (choice, recorded) =>
        choice === "platform"
          ? {
              ...workingManager(dir),
              install: async () => {
                await recorded(["install-e2e-probe", "--probe"]);
                throw new Error("Service manager command failed");
              },
            }
          : workingManager(dir),
    });
    expect(report.manager).toBe("foreground");
    expect(lines.find((line) => line.startsWith("fallback service-manager foreground"))).toBe(
      "fallback service-manager foreground: Service manager command failed (install-e2e-probe --probe: no user manager here)",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a runner with no engine, or with no tools, is a failed proof", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-runner-"));
  try {
    const lines: string[] = [];
    const report = await proveRunner({
      exec: fakeExec({ ...ANSWERS, "docker inspect patrol-install-e2e-probe": { code: 1, err: "no engine\n" } }),
      user: "runner",
      uid: 1001,
      platform: "linux",
      dir,
      home: dir,
      log: (line) => lines.push(line),
    });
    expect(report.engine).toEqual({ ok: false, detail: "docker does not answer: no engine" });
    expect(lines[0]).toBe("FAIL engine docker does not answer: no engine");

    // A missing binary is the executor's 127, which an absent container also looks like: it is named as missing.
    const missing = await proveRunner({
      exec: fakeExec({ ...ANSWERS, "docker inspect patrol-install-e2e-probe": { code: 127, err: "not found\n" } }),
      user: "runner",
      uid: 1001,
      platform: "linux",
      dir,
      home: dir,
      log: () => {},
    });
    expect(missing.engine).toEqual({ ok: false, detail: "docker is not installed" });

    const noTools = await proveRunner({
      exec: fakeExec({ ...ANSWERS, "bun --version": { code: 127, err: "bun: not found\n" } }),
      user: "runner",
      uid: 1001,
      platform: "linux",
      dir,
      home: dir,
      log: () => {},
    });
    expect(noTools.tools.ok).toBe(false);
    expect(noTools.tools.detail).toContain("bun does not answer");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the deploy's adapter receives the unit the job describes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-systemd-"));
  try {
    const exec = fakeExec({}, {});
    const manager = platformManager(exec, dir, 1001, "linux");
    const unit = probeUnit(dir);
    await manager.install(unit);
    const file = readFileSync(join(dir, ".config/systemd/user/patrol-install-e2e-probe.service"), "utf8");
    expect(file).toContain(`ExecStart=`);
    expect(file).toContain(`install-e2e-ready`);
    expect(file).toContain(`WantedBy=default.target`);
    expect(manager.installed(unit)).toBe(true);
    // What the adapter asks the platform is its own business; the job only cares that the unit is written and loaded.
    expect(exec.calls.length).toBeGreaterThan(0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a unit the manager cannot unload is still taken back from the home", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-systemd-"));
  try {
    const unit = probeUnit(dir);
    const file = join(dir, ".config/systemd/user/patrol-install-e2e-probe.service");
    await platformManager(fakeExec({}, {}), dir, 1001, "linux").install(unit);
    expect(existsSync(file)).toBe(true);
    const refusing = platformManager(fakeExec({}, { code: 1, err: "no user manager\n" }), dir, 1001, "linux");
    await expect(refusing.remove(unit)).rejects.toThrow("Service manager command failed");
    expect(existsSync(file)).toBe(false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the runner uses the deploy foreground adapter instead of a separate implementation", () => {
  const source = readFileSync(join(import.meta.dir, "runner.ts"), "utf8");
  expect(source).toContain("../../deploy/platform/foreground.ts");
  expect(existsSync(join(import.meta.dir, "foreground.ts"))).toBe(false);
});
