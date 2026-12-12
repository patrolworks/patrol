import { expect, test } from "bun:test";
import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parse, stringify } from "yaml";
import { loadShellConfig } from "../apps/shell/src/server/config.ts";
import { refreshShell } from "./shell-config.ts";
import { fakeMachine, fakePatrolConfig, OLD } from "./support.ts";

test("shell configuration follows installed records, even for a new registry module", async () => {
  const m = fakeMachine();
  m.installed("alpha", OLD);
  await refreshShell(m.deps, false);
  const config = parse(readFileSync(join(m.at.configDir, "shell.yaml"), "utf8"));
  expect(config.modules).toEqual({ alpha: { url: "http://127.0.0.1:3100" } });
});

test("the file the deploy writes is one the shell itself accepts, with and without modules", async () => {
  const m = fakeMachine();
  const path = join(m.at.configDir, "shell.yaml");
  await refreshShell(m.deps, false);
  expect(loadShellConfig(path).modules).toEqual({});
  m.installed("alpha", OLD);
  await refreshShell(m.deps, false);
  const loaded = loadShellConfig(path);
  expect(loaded.modules).toEqual({ alpha: { url: "http://127.0.0.1:3100" } });
  expect(loaded.shell.host).toBe("127.0.0.1");
});

test("refreshShell writes mode 0600 and never writes secrets or stray keys into shell.yaml", async () => {
  const m = fakeMachine();
  mkdirSync(m.at.configDir, { recursive: true });
  writeFileSync(
    m.at.config,
    fakePatrolConfig("shell:\n  port: 4321\n  trusted_hosts: [127.0.0.1, patrol.example.com]\n"),
  );
  const secretsPath = join(m.at.configDir, "shell-secrets.env");
  const entries = [
    ["PATROL_SHELL_DATABASE_URL", "postgres://shell:sentinel-db-pw@127.0.0.1:5432/patrol"],
    ["PATROL_SHELL_OMNIPATROL_READ_TOKEN", "sentinel-read-token"],
    ["PATROL_SHELL_OMNIPATROL_OPERATOR_TOKEN", "sentinel-operator-token"],
    ["PATROL_SHELL_TRACEPATROL_READ_TOKEN", "sentinel-trace-token"],
    ["PATROL_SHELL_CONTEXTPATROL_READ_TOKEN", "sentinel-context-token"],
  ] as const;
  writeFileSync(secretsPath, entries.map(([key, value]) => `${key}=${value}`).join("\n"), { mode: 0o600 });
  const path = join(m.at.configDir, "shell.yaml");
  writeFileSync(
    path,
    stringify({
      shell: {
        host: "127.0.0.1",
        port: 4321,
        trusted_hosts: ["127.0.0.1", "patrol.example.com"],
        token: "leaked-secret",
      },
      modules: {},
    }),
    { mode: 0o644 },
  );
  m.installed("alpha", OLD);
  await refreshShell(m.deps, false);
  expect(statSync(path).mode & 0o777).toBe(0o600);
  const raw = readFileSync(path, "utf8");
  expect(raw).not.toMatch(/sentinel-|DATABASE_URL|TOKEN|PASSWORD|leaked-secret/);
  const loaded = loadShellConfig(path);
  expect(loaded.shell).toEqual({
    host: "127.0.0.1",
    port: 4321,
    trusted_hosts: ["127.0.0.1", "patrol.example.com"],
  });
});
