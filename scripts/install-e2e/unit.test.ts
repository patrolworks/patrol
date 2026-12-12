import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { foregroundManager, hostForeground } from "../../deploy/platform/foreground.ts";
import type { ServiceManager } from "../../deploy/platform/manager.ts";
import { PROBE_UNIT, probeUnit, proveUnit } from "./unit.ts";

test("the proof brings a unit up, reads what it wrote and takes it down", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-unit-"));
  try {
    const manager = hostForeground(dir);
    const probe = await proveUnit(manager, dir, { waitMs: 15_000 });
    expect(probe).toEqual({ ok: true, detail: `unit ${PROBE_UNIT} active` });
    expect(manager.installed(probeUnit(dir))).toBe(false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a unit that never comes up is a failed proof, never a silent pass", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-unit-"));
  try {
    const manager: ServiceManager = {
      ...foregroundManager({
        dir,
        spawn: () => ({ pid: 999_999, supervisor: "/checkout/deploy/platform/supervisor.ts" }),
        owns: () => false,
        started: () => null,
        members: () => [],
        signal: () => {},
        inspect: () => null,
        sleep: async () => {},
      }),
    };
    const probe = await proveUnit(manager, dir, { waitMs: 100, sleep: async () => {} });
    expect(probe.ok).toBe(false);
    expect(probe.detail).toContain(PROBE_UNIT);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a manager that refuses the unit says why", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-install-e2e-unit-"));
  try {
    const manager = foregroundManager({
      dir,
      spawn: () => ({ pid: 999_999, supervisor: "/checkout/deploy/platform/supervisor.ts" }),
      owns: () => false,
      started: () => null,
      members: () => [],
      signal: () => {},
      inspect: () => null,
      sleep: async () => {},
    });
    const probe = await proveUnit({ ...manager, install: async () => Promise.reject(new Error("no manager")) }, dir);
    expect(probe).toEqual({ ok: false, detail: "no manager" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
