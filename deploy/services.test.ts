import { expect, test } from "bun:test";
import { layout } from "./layout.ts";
import { renderLaunchd, renderSystemd } from "./platform/manager.ts";
import { services } from "./services.ts";

test("base units contain the shell, deploy and boot, with no secret", () => {
  const units = services(layout("/home/example"), "/usr/bin/bun");
  expect(units.map((unit) => unit.name)).toEqual(["shell", "deploy", "boot"]);
  expect(units.find((unit) => unit.name === "deploy")?.interval).toBe(60);
  for (const unit of units) {
    expect(renderLaunchd(unit)).not.toMatch(/TOKEN|PASSWORD|DATABASE_URL|SECRET/);
    expect(renderSystemd(unit).service).not.toMatch(/TOKEN|PASSWORD|DATABASE_URL|SECRET/);
  }
});

test("shell unit runs main.ts with KeepAlive, RunAtLoad, log path, and isolated env", () => {
  const at = layout("/home/example");
  const [shell] = services(at, "/usr/bin/bun");
  if (!shell) throw new Error("Expected shell unit");
  expect(shell.name).toBe("shell");
  expect(shell.command).toBe("/usr/bin/bun");
  expect(shell.args).toEqual(["/home/example/.patrol/current/patrol/apps/shell/src/main.ts"]);
  expect(shell.keepAlive).toBe(true);
  expect(shell.runAtLoad).toBe(true);
  expect(shell.interval).toBeUndefined();
  expect(shell.logs).toBe("/home/example/.patrol/logs/com.patrol.shell.log");
  expect(Object.keys(shell.env).sort()).toEqual(["HOME", "PATH"]);

  const darwinUnit = renderLaunchd(shell);
  expect(darwinUnit).toContain("<string>com.patrol.shell</string>");
  expect(darwinUnit).toContain("<string>/usr/bin/env</string><string>-i</string>");
  expect(darwinUnit).toContain("<key>RunAtLoad</key><true/>");
  expect(darwinUnit).toContain("<key>KeepAlive</key><true/>");
  expect(darwinUnit).toContain("<key>Umask</key><integer>63</integer>");
  expect(darwinUnit).toContain(
    "<key>StandardOutPath</key><string>/home/example/.patrol/logs/com.patrol.shell.log</string>",
  );
  expect(darwinUnit).toContain(
    "<key>StandardErrorPath</key><string>/home/example/.patrol/logs/com.patrol.shell.log</string>",
  );

  const linuxUnit = renderSystemd(shell);
  expect(linuxUnit.timer).toBeNull();
  expect(linuxUnit.service).toContain('ExecStart="/usr/bin/env" "-i"');
  expect(linuxUnit.service).toContain("Restart=always");
  expect(linuxUnit.service).toContain("UMask=0077");
  expect(linuxUnit.service).toContain("StandardOutput=append:/home/example/.patrol/logs/com.patrol.shell.log");
  expect(linuxUnit.service).toContain("StandardError=append:/home/example/.patrol/logs/com.patrol.shell.log");
});
