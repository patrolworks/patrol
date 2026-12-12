import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ModuleManifest } from "../contract/module/manifest.ts";
import { moduleSecretsPath, pairCredentials, shellSecretsPath, unpairCredentials } from "./credentials.ts";
import { layout } from "./layout.ts";
import { readEnvFile } from "./postgres.ts";

const root = mkdtempSync(join(tmpdir(), "patrol-creds-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

function makeManifest(id: string, credentials?: ModuleManifest["credentials"]): ModuleManifest {
  return {
    id,
    title: id,
    version: "1.0.0",
    health: { live: "/health/live", ready: "/health" },
    services: [{ name: "api", command: "run" }],
    secrets: ["DATABASE_URL", "READ_TOKEN", "OPERATOR_TOKEN"],
    ...(credentials === undefined ? {} : { credentials }),
    config: `${id}.yaml`,
    database: "postgres",
    lifecycle: { install: "i", upgrade: "u", rollback: "r", verify: "v" },
    listen: { port: 3100 },
  };
}

test("pairCredentials generates random 0600 tokens once, preserves DB URLs, and never prints secrets", () => {
  const home = mkdtempSync(join(root, "case-"));
  const at = layout(home);
  const manifest = makeManifest("alpha", [
    { secret: "READ_TOKEN", role: "read" },
    { secret: "OPERATOR_TOKEN", role: "operator" },
  ]);
  const shellPath = shellSecretsPath(at);
  const modPath = moduleSecretsPath(at, "alpha");
  mkdirSync(at.configDir, { recursive: true });
  writeFileSync(
    shellPath,
    ["PATROL_SHELL_DATABASE_URL", "postgres://patrol:secret@127.0.0.1:5432/patrol"].join("=").concat("\n"),
    {
      mode: 0o600,
    },
  );
  writeFileSync(
    modPath,
    ["PATROL_ALPHA_DATABASE_URL", "postgres://alpha:secret@127.0.0.1:5432/alpha"].join("=").concat("\n"),
    {
      mode: 0o600,
    },
  );

  const logs: string[] = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...args) => logs.push(args.map(String).join(" "));
  console.error = (...args) => logs.push(args.map(String).join(" "));
  try {
    expect(pairCredentials(at, manifest)).toEqual({ paired: 2 });
  } finally {
    console.log = origLog;
    console.error = origErr;
  }

  expect(statSync(modPath).mode & 0o777).toBe(0o600);
  expect(statSync(shellPath).mode & 0o777).toBe(0o600);

  const modEnv = readEnvFile(modPath);
  const shellEnv = readEnvFile(shellPath);
  const readVal = modEnv.get("PATROL_ALPHA_READ_TOKEN") ?? "";
  const opVal = modEnv.get("PATROL_ALPHA_OPERATOR_TOKEN") ?? "";
  expect(readVal).toMatch(/^[0-9a-f]{64}$/);
  expect(opVal).toMatch(/^[0-9a-f]{64}$/);
  expect(readVal).not.toBe(opVal);
  expect(shellEnv.get("PATROL_SHELL_ALPHA_READ_TOKEN")).toBe(readVal);
  expect(shellEnv.get("PATROL_SHELL_ALPHA_OPERATOR_TOKEN")).toBe(opVal);
  expect(modEnv.get("PATROL_ALPHA_DATABASE_URL")).toBe("postgres://alpha:secret@127.0.0.1:5432/alpha");
  expect(shellEnv.get("PATROL_SHELL_DATABASE_URL")).toBe("postgres://patrol:secret@127.0.0.1:5432/patrol");
  expect(logs.join("\n")).not.toContain(readVal);
  expect(logs.join("\n")).not.toContain(opVal);

  // Idempotent on second call: existing values are kept without rotation.
  pairCredentials(at, manifest);
  expect(readEnvFile(modPath).get("PATROL_ALPHA_READ_TOKEN")).toBe(readVal);
  expect(readEnvFile(shellPath).get("PATROL_SHELL_ALPHA_OPERATOR_TOKEN")).toBe(opVal);

  // Explicit rotation replaces generated values in both files.
  pairCredentials(at, manifest, { rotate: true });
  const rotatedRead = readEnvFile(modPath).get("PATROL_ALPHA_READ_TOKEN") ?? "";
  const rotatedOp = readEnvFile(modPath).get("PATROL_ALPHA_OPERATOR_TOKEN") ?? "";
  expect(rotatedRead).toMatch(/^[0-9a-f]{64}$/);
  expect(rotatedRead).not.toBe(readVal);
  expect(rotatedOp).not.toBe(opVal);
  expect(readEnvFile(shellPath).get("PATROL_SHELL_ALPHA_READ_TOKEN")).toBe(rotatedRead);
  expect(readEnvFile(shellPath).get("PATROL_SHELL_ALPHA_OPERATOR_TOKEN")).toBe(rotatedOp);
});

test("unpairCredentials removes only the target module tokens and keeps other modules and database URL", () => {
  const home = mkdtempSync(join(root, "unpair-"));
  const at = layout(home);
  const shellPath = shellSecretsPath(at);
  mkdirSync(at.configDir, { recursive: true });
  writeFileSync(
    shellPath,
    [
      ["PATROL_SHELL_DATABASE_URL", "postgres://patrol:db@127.0.0.1:5432/patrol"],
      ["PATROL_SHELL_BETA_READ_TOKEN", "0".repeat(64)],
    ]
      .map(([k, v]) => `${k}=${v}`)
      .join("\n")
      .concat("\n"),
    { mode: 0o600 },
  );
  pairCredentials(at, makeManifest("alpha", [{ secret: "READ_TOKEN", role: "read" }]));
  expect(readEnvFile(shellPath).has("PATROL_SHELL_ALPHA_READ_TOKEN")).toBe(true);

  unpairCredentials(at, "alpha");
  const after = readEnvFile(shellPath);
  expect(after.has("PATROL_SHELL_ALPHA_READ_TOKEN")).toBe(false);
  expect(after.get("PATROL_SHELL_BETA_READ_TOKEN")).toBe("0".repeat(64));
  expect(after.get("PATROL_SHELL_DATABASE_URL")).toBe("postgres://patrol:db@127.0.0.1:5432/patrol");
  expect(statSync(shellPath).mode & 0o777).toBe(0o600);
});

test("module without credentials creates no token lines", () => {
  const home = mkdtempSync(join(root, "none-"));
  const at = layout(home);
  expect(pairCredentials(at, makeManifest("empty"))).toEqual({ paired: 0 });
  expect(() => readFileSync(shellSecretsPath(at), "utf8")).toThrow();
});

test("static offer credentials are generated even when they are not shell credentials", () => {
  const home = mkdtempSync(join(root, "static-offer-"));
  const at = layout(home);
  const manifest = {
    ...makeManifest("alpha"),
    offers: [{ name: "sample", grant: "static" as const, credential: "READ_TOKEN", urls: { api: { path: "/" } } }],
  };
  expect(pairCredentials(at, manifest).paired).toBe(1);
  const before = readEnvFile(moduleSecretsPath(at, "alpha")).get("PATROL_ALPHA_READ_TOKEN");
  expect(before).toMatch(/^[0-9a-f]{64}$/);
  expect(() => readFileSync(shellSecretsPath(at), "utf8")).toThrow();
  pairCredentials(at, manifest, { rotate: true });
  expect(readEnvFile(moduleSecretsPath(at, "alpha")).get("PATROL_ALPHA_READ_TOKEN")).not.toBe(before);
});
