import { expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ModuleBackend } from "./registry.ts";
import { credentialsOf, loadShellSecrets } from "./secrets.ts";

const readRoute = (pattern: RegExp) => ({
  method: "GET",
  pattern,
  role: "viewer" as const,
  credential: "read" as const,
  upstream: (path: string) => path,
});

const operatorRoute = (pattern: RegExp) => ({
  method: "POST",
  pattern,
  role: "operator" as const,
  credential: "operator" as const,
  upstream: (path: string) => path,
});

test("module secrets load PATROL_SHELL_<ID>_<ROLE>_TOKEN generically and follow module role declarations", () => {
  const dir = mkdtempSync(join(tmpdir(), "shell-secrets-"));
  const path = join(dir, "secrets.env");
  const dbUrl = `postgres://patrol:${crypto.randomUUID()}@127.0.0.1:5432/patrol`;
  const omniRead = crypto.randomUUID();
  const traceRead = crypto.randomUUID();
  const contextRead = crypto.randomUUID();
  const customOp = crypto.randomUUID();
  try {
    const entries = [
      ["PATROL_SHELL_DATABASE_URL", dbUrl],
      ["PATROL_SHELL_OMNIPATROL_READ_TOKEN", omniRead],
      ["PATROL_SHELL_TRACEPATROL_READ_TOKEN", traceRead],
      ["PATROL_SHELL_CONTEXTPATROL_READ_TOKEN", contextRead],
    ] as const;
    writeFileSync(path, `${entries.map(([key, value]) => `${key}=${value}`).join("\n")}\n`, { mode: 0o600 });

    const backends: ModuleBackend[] = [
      {
        id: "patrol",
        backend: "omnipatrol",
        prefix: "/api/patrol",
        routes: [readRoute(/^\/c$/), operatorRoute(/^\/c$/)],
      },
      { id: "trace", backend: "tracepatrol", prefix: "/api/trace", routes: [readRoute(/^\/s$/)] },
      { id: "context", backend: "contextpatrol", prefix: "/api/context", routes: [readRoute(/^\/r$/)] },
    ];
    const secrets = loadShellSecrets(path);
    expect(secrets.PATROL_SHELL_DATABASE_URL).toBe(dbUrl);

    const getCredential = credentialsOf(secrets, backends);
    // Module with operator routes never falls back from read token to operator credential.
    expect(getCredential("omnipatrol", "read")).toBe(omniRead);
    expect(getCredential("omnipatrol", "operator")).toBeNull();
    // Modules with only read routes reuse READ_TOKEN for both credential kinds.
    expect(getCredential("tracepatrol", "read")).toBe(traceRead);
    expect(getCredential("tracepatrol", "operator")).toBe(traceRead);
    expect(getCredential("contextpatrol", "read")).toBe(contextRead);
    expect(getCredential("contextpatrol", "operator")).toBe(contextRead);

    // Custom module registry without hardcoded module names works the same way.
    const customPath = join(dir, "custom.env");
    writeFileSync(customPath, `${["PATROL_SHELL_CUSTOM_MOD_OPERATOR_TOKEN", customOp].join("=")}\n`, { mode: 0o600 });
    const customSecrets = loadShellSecrets(customPath, { modules: ["custom-mod"] });
    const customCred = credentialsOf(customSecrets);
    expect(customCred("omnipatrol", "operator")).toBeNull();
    expect(customSecrets.PATROL_SHELL_CUSTOM_MOD_OPERATOR_TOKEN).toBe(customOp);

    // Permissions, unknown keys, un-roled token keys, and whitespace are rejected.
    chmodSync(path, 0o644);
    expect(() => loadShellSecrets(path)).toThrow("0600");
    chmodSync(path, 0o600);
    writeFileSync(path, "PATROL_SHELL_UNKNOWN=value\n");
    expect(() => loadShellSecrets(path)).toThrow();
    writeFileSync(path, "PATROL_SHELL_BOGUS_READ_TOKEN=value\n");
    expect(() => loadShellSecrets(path)).toThrow();
    writeFileSync(path, "PATROL_SHELL_TRACEPATROL_TOKEN=value\n");
    expect(() => loadShellSecrets(path)).toThrow();
    writeFileSync(path, "PATROL_SHELL_TRACEPATROL_READ_TOKEN=bad value\n");
    expect(() => loadShellSecrets(path)).toThrow();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
