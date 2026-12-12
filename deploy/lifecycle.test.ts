import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { dirname } from "node:path";
import { parseManifest } from "../contract/module/manifest.ts";
import { layout } from "./layout.ts";
import { lifecycle, unitsFor, withDrain } from "./lifecycle.ts";

test("a module lifecycle executes only its declared command from its own tree", async () => {
  const manifest = parseManifest(JSON.parse(readFileSync("contract/module/example.json", "utf8")));
  const calls: { argv: string[]; cwd?: string; env?: Record<string, string> }[] = [];
  const exec = async (argv: string[], options?: { cwd?: string; env?: Record<string, string> }) => {
    calls.push({ argv, ...(options?.cwd ? { cwd: options.cwd } : {}), ...(options?.env ? { env: options.env } : {}) });
    return { code: 0, out: "", err: "" };
  };
  await lifecycle(exec, "/release/example", manifest, "install");
  // The module's own commands see the address its services are given: a verify that asks the port needs no file.
  expect(calls).toEqual([
    {
      argv: ["sh", "-c", manifest.lifecycle.install],
      cwd: "/release/example",
      env: { PATROL_EXAMPLE_HOST: "127.0.0.1", PATROL_EXAMPLE_PORT: String(manifest.listen.port) },
    },
  ]);
  await lifecycle(exec, "/release/example", manifest, "backup");
  expect(calls).toHaveLength(1);
  const units = unitsFor(layout("/home/example"), "/release/example", manifest);
  expect(units[0]?.env.PATROL_EXAMPLE_HOST).toBe("127.0.0.1");
  expect(units[0]?.env.PATROL_EXAMPLE_PORT).toBe(String(manifest.listen.port));
});

test("a module unit finds bun and the tools of a user install, where the unit runs with an empty environment", () => {
  const base = parseManifest(JSON.parse(readFileSync("contract/module/example.json", "utf8")));
  const path = unitsFor(layout("/home/example"), "/release/example", base)[0]?.env.PATH?.split(":");
  expect(path).toContain("/home/example/.bun/bin");
  expect(path).toContain("/opt/homebrew/bin");
  expect(path).toContain("/usr/local/bin");
  // The runtime that is deploying comes first: a job that installs under one home and runs the deploy with a runtime
  // of another one (a CI runner) still gets a unit that finds it.
  expect(path?.[0]).toBe(dirname(process.execPath));
  expect(path?.filter((entry) => entry === dirname(process.execPath))).toHaveLength(1);
});

test("drain always resumes, preserves errors, and uses a bounded executor", async () => {
  const base = parseManifest(JSON.parse(readFileSync("contract/module/example.json", "utf8")));
  const manifest = { ...base, lifecycle: { ...base.lifecycle, drain: "module-drain" } };
  for (const failure of ["on", "upgrade", "both", "off", "none"] as const) {
    const calls: string[] = [];
    const exec = async (argv: string[], options?: { timeout?: number }) => {
      const line = argv[2] ?? "";
      calls.push(line);
      if (line === "module-drain on") expect(options?.timeout).toBe(600_000);
      const fails =
        (line.endsWith(" on") && (failure === "on" || failure === "both")) ||
        (line.endsWith(" off") && (failure === "off" || failure === "both"));
      return { code: fails ? 1 : 0, out: "", err: "" };
    };
    const job = () =>
      withDrain(exec, "/release", manifest, async () => {
        calls.push("upgrade");
        if (failure === "upgrade") throw new Error("upgrade failed");
      });
    if (failure === "none") await job();
    else {
      const error = await job().then(
        () => "no error",
        (e: Error) => e.message,
      );
      if (failure === "on" || failure === "both") expect(error).toContain("drain on failed");
      if (failure === "upgrade") expect(error).toContain("upgrade failed");
      if (failure === "off" || failure === "both") expect(error).toContain("attention: drained");
    }
    expect(calls.at(-1)).toBe("module-drain off");
    expect(calls.includes("upgrade")).toBe(failure !== "on" && failure !== "both");
  }
  const calls: string[] = [];
  await withDrain(
    async (argv) => {
      calls.push(argv.join(" "));
      return { code: 0, out: "", err: "" };
    },
    "/release",
    base,
    async () => {
      calls.push("work");
    },
  );
  expect(calls).toEqual(["work"]);
});

test("a failed lifecycle command says why: the last lines of what it printed, and no more", async () => {
  const base = parseManifest(JSON.parse(readFileSync("contract/module/example.json", "utf8")));
  const noisy = Array.from({ length: 20 }, (_, i) => `line ${i + 1}`).join("\n");
  const exec = async () => ({ code: 1, out: "", err: `${noisy}\nthe tree has uncommitted changes` });
  const error = await lifecycle(exec, "/release/example", base, "install").catch((e: Error) => e);
  expect(error).toBeInstanceOf(Error);
  const message = (error as Error).message;
  expect(message).toContain(`${base.id} install failed`);
  expect(message).toContain("the tree has uncommitted changes");
  expect(message).toContain("line 20");
  expect(message).not.toContain("line 1\n");
  expect(message.split("\n").length).toBeLessThanOrEqual(7);
  // Nothing printed, nothing to add.
  const silent = await lifecycle(async () => ({ code: 2, out: "", err: "" }), "/r", base, "install").catch(
    (e: Error) => e,
  );
  expect((silent as Error).message).toBe(`${base.id} install failed`);
});

test("an explicit namespace reaches lifecycle commands but is absent in the default", async () => {
  const manifest = parseManifest(JSON.parse(readFileSync("contract/module/example.json", "utf8")));
  const envs: Record<string, string>[] = [];
  const exec = async (_argv: string[], options?: { env?: Record<string, string> }) => {
    envs.push(options?.env ?? {});
    return { code: 0, out: "", err: "" };
  };
  await lifecycle(exec, "/release", manifest, "install", undefined, "ci-a");
  await lifecycle(exec, "/release", manifest, "install");
  expect(envs[0]?.PATROL_NAMESPACE).toBe("ci-a");
  expect(envs[1]?.PATROL_NAMESPACE).toBeUndefined();
});

test("module service names and environment follow the namespace", async () => {
  const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { fakePatrolConfig } = await import("./support.ts");
  const home = mkdtempSync(join(tmpdir(), "patrol-unit-"));
  try {
    const at = layout(home);
    mkdirSync(at.configDir, { recursive: true });
    writeFileSync(
      at.config,
      fakePatrolConfig("namespace: ci-a\npostgres: {port: 55444, test_port: 55443}\nshell: {port: 55445}\n"),
    );
    const manifest = parseManifest(JSON.parse(readFileSync("contract/module/example.json", "utf8")));
    const unit = unitsFor(at, "/release/example", manifest)[0];
    expect(unit?.name.startsWith("ci-a-example-")).toBe(true);
    expect(unit?.env.PATROL_NAMESPACE).toBe("ci-a");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
