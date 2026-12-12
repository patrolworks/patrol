import { expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { writeInstalled } from "./machine.ts";
import { MODULES } from "./plan.ts";
import { status } from "./status.ts";
import { fakeMachine, fakePatrolConfig, OLD } from "./support.ts";

function withManifest(
  releaseDir: string,
  id: string,
  services: { name: string; command: string }[] = [{ name: "example", command: "run" }],
  ready = "/health",
) {
  const fixture = JSON.parse(readFileSync("contract/module/example.json", "utf8"));
  fixture.id = id;
  fixture.services = services;
  fixture.health.ready = ready;
  writeFileSync(join(releaseDir, "patrol.module.json"), JSON.stringify(fixture));
}

test("status lists the base and installed modules only, including drain attention", async () => {
  const m = fakeMachine((line) => (line.includes("inspect") ? { code: 1, err: "not found" } : undefined));
  m.installed("patrol", OLD);
  m.installed("tracepatrol", OLD);
  const lines = await status(m.deps);
  expect(lines[0]).toBe("postgres: stopped (127.0.0.1:5432)");
  expect(lines[1]).toContain("shell");
  expect(lines.some((line) => line.startsWith("tracepatrol"))).toBe(true);
  expect(lines.some((line) => line.startsWith("contextpatrol"))).toBe(false);
});

test("status reports configured postgres.port from patrol.yaml", async () => {
  const m = fakeMachine((line) =>
    line.includes("inspect")
      ? {
          out: JSON.stringify([
            { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
          ]),
        }
      : undefined,
  );
  writeFileSync(m.at.config, fakePatrolConfig("postgres:\n  port: 5433\n"));
  const lines = await status(m.deps);
  expect(lines[0]).toBe("postgres: running (127.0.0.1:5433)");
});

test("status follows the registry order, not the alphabet", async () => {
  const m = fakeMachine((line) => (line.includes("inspect") ? { code: 1, err: "not found" } : undefined));
  for (const id of ["contextpatrol", "tracepatrol"]) m.installed(id, OLD);
  const listed = (await status(m.deps)).filter((line) => !line.startsWith("postgres") && !line.startsWith("shell"));
  expect(listed.map((line) => line.slice(0, line.indexOf(":")))).toEqual(
    MODULES.filter((id) => id === "tracepatrol" || id === "contextpatrol"),
  );
});

test("status reports stopped, previous release, and drain attention when units are not running", async () => {
  const m = fakeMachine((line) => (line.includes("inspect") ? { code: 1, err: "not found" } : undefined));
  m.installed("patrol", "2".repeat(40), OLD);
  writeInstalled(m.at.installed("tracepatrol"), { sha: "2".repeat(40), previous: OLD, attention: "drained" });
  const probed: string[] = [];
  const lines = await status(m.deps, {
    probe: async (url) => {
      probed.push(url);
      return true;
    },
  });
  expect(lines[1]).toBe(`shell: ${"2".repeat(40)} (stopped, previous: ${OLD})`);
  expect(lines[2]).toBe(`tracepatrol: ${"2".repeat(40)} (stopped, previous: ${OLD}, attention: drained)`);
  expect(probed).toEqual([]);
});

test("status reports running and health readiness for shell and installed modules", async () => {
  const m = fakeMachine((line) => {
    if (line.includes("inspect")) return { code: 1, err: "not found" };
    if (
      line.includes("print gui/501/com.patrol.shell") ||
      line.includes("print gui/501/com.patrol.tracepatrol-stack") ||
      line.includes("print gui/501/com.patrol.contextpatrol-api")
    ) {
      return { out: "state = running" };
    }
    return undefined;
  });
  m.installed("patrol", OLD);
  writeFileSync(m.at.config, fakePatrolConfig("shell: { port: 4321 }\n"));
  writeFileSync(
    join(m.at.configDir, "shell.yaml"),
    "shell:\n  host: 127.0.0.1\n  port: 9999\n  trusted_hosts:\n    - 127.0.0.1\nmodules: {}\n",
  );
  m.installed("tracepatrol", OLD);
  withManifest(m.release("tracepatrol", OLD), "tracepatrol", [{ name: "stack", command: "run" }], "/health");
  m.installed("contextpatrol", OLD);
  writeInstalled(m.at.installed("contextpatrol"), { sha: OLD, previous: null, url: "http://127.0.0.1:3212" });
  withManifest(m.release("contextpatrol", OLD), "contextpatrol", [{ name: "api", command: "run" }], "/ready");

  const probed: string[] = [];
  const lines = await status(m.deps, {
    probe: async (url) => {
      probed.push(url);
      return !url.includes(":3212");
    },
  });
  expect(probed).toEqual([
    "http://127.0.0.1:4321/health/live",
    "http://127.0.0.1:3100/health",
    "http://127.0.0.1:3212/ready",
  ]);
  expect(lines[1]).toBe(`shell: ${OLD} (running, healthy)`);
  expect(lines[2]).toBe(`tracepatrol: ${OLD} (running, healthy)`);
  expect(lines[3]).toBe(`contextpatrol: ${OLD} (running, unhealthy)`);
});

test("status marks multi-service module stopped if any declared unit is not running", async () => {
  const m = fakeMachine((line) => {
    if (line.includes("inspect")) return { code: 1, err: "not found" };
    if (line.includes("print gui/501/com.patrol.omnipatrol-api")) return { out: "state = running" };
    return undefined;
  });
  m.installed("omnipatrol", OLD);
  writeInstalled(m.at.installed("omnipatrol"), { sha: OLD, previous: null, url: "http://127.0.0.1:3204" });
  withManifest(
    m.release("omnipatrol", OLD),
    "omnipatrol",
    [
      { name: "bridge", command: "run" },
      { name: "api", command: "api" },
    ],
    "/health",
  );

  const lines = await status(m.deps, { probe: async () => true });
  expect(lines[2]).toBe(`omnipatrol: ${OLD} (stopped)`);
});
