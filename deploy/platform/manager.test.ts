import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { layout } from "../layout.ts";
import { services } from "../services.ts";
import { serviceManager } from "./host.ts";
import { managerFor, renderLaunchd, renderSystemd, type Unit } from "./manager.ts";

const unit: Unit = {
  name: "deploy",
  command: "/usr/bin/bun",
  args: ["/srv/patrol/main.ts", "run-pending"],
  env: { PATH: "/usr/bin" },
  workdir: "/srv/patrol",
  keepAlive: false,
  runAtLoad: true,
  interval: 60,
  logs: "/tmp/deploy.log",
};

const persistent: Unit = {
  name: "bridge",
  command: unit.command,
  args: unit.args,
  env: unit.env,
  workdir: unit.workdir,
  keepAlive: true,
  runAtLoad: true,
  logs: unit.logs,
};

test("the same unit renders the command, isolated environment, directory, logs and interval on both platforms", () => {
  const mac = renderLaunchd(unit);
  expect(mac).toContain("<string>/usr/bin/env</string><string>-i</string><string>PATH=/usr/bin</string>");
  expect(mac).toContain("<string>/usr/bin/bun</string>");
  expect(mac).toContain("<key>WorkingDirectory</key><string>/srv/patrol</string>");
  expect(mac).toContain("<key>StandardOutPath</key><string>/tmp/deploy.log</string>");
  expect(mac).toContain("<key>StandardErrorPath</key><string>/tmp/deploy.log</string>");
  expect(mac).toContain("<key>StartInterval</key><integer>60</integer>");
  const linux = renderSystemd(unit);
  expect(linux.service).toContain('WorkingDirectory="/srv/patrol"');
  expect(linux.service).toContain('"/usr/bin/env" "-i" "PATH=/usr/bin" "/usr/bin/bun"');
  expect(linux.service).toContain("StandardOutput=append:/tmp/deploy.log");
  expect(linux.service).toContain("StandardError=append:/tmp/deploy.log");
  expect(linux.timer).toContain("OnUnitActiveSec=60s");
  expect(linux.timer).toContain("OnBootSec=1s");
  expect(linux.timer).toContain("Unit=patrol-deploy.service");
  expect(renderLaunchd(persistent)).toContain("<key>KeepAlive</key><true/>");
  expect(renderSystemd(persistent).service).toContain("Restart=always");
  expect(renderSystemd(persistent).timer).toBeNull();
  expect(() => renderLaunchd({ ...unit, interval: 0 })).toThrow("Invalid interval");
  expect(() => renderSystemd({ ...unit, name: "Bad Name" })).toThrow("Invalid service name");
  expect(() => renderLaunchd({ ...unit, env: { "BAD KEY": "x" } })).toThrow("Invalid environment");
  expect(() => renderSystemd({ ...unit, args: ["one\ntwo"] })).toThrow("Invalid service value");
});

test("service managers invoke the expected commands using only their executor", async () => {
  for (const platform of ["darwin", "linux"] as const) {
    const calls: string[][] = [];
    const writes: string[] = [];
    const removals: string[] = [];
    let gone = false;
    const manager = managerFor(platform, {
      home: "/tmp/test",
      uid: 501,
      exists: () => false,
      exec: async (args) => {
        calls.push(args);
        // After the bootout, launchd no longer knows the unit.
        if (args[1] === "bootout") gone = true;
        return { code: args[1] === "print" && gone ? 113 : 0, out: "active", err: "" };
      },
      write: async (path) => {
        writes.push(path);
      },
      remove: async (path) => {
        removals.push(path);
      },
    });
    await manager.install(unit);
    await manager.start(unit);
    await manager.stop(unit);
    await manager.restart(unit);
    expect(await manager.status(unit)).toBe("active");
    await manager.remove(unit);
    expect(writes).toEqual(
      platform === "darwin"
        ? ["/tmp/test/Library/LaunchAgents/com.patrol.deploy.plist"]
        : [
            "/tmp/test/.config/systemd/user/patrol-deploy.service",
            "/tmp/test/.config/systemd/user/patrol-deploy.timer",
          ],
    );
    expect(calls.map((call) => call[0])).toEqual(
      Array(calls.length).fill(platform === "darwin" ? "launchctl" : "systemctl"),
    );
    const commands = calls.map((call) => call.join(" ")).join("\n");
    if (platform === "darwin") {
      for (const command of [
        "bootstrap",
        "enable",
        "kickstart",
        "disable",
        "kill SIGTERM",
        "kickstart -k",
        "print",
        "bootout",
      ])
        expect(commands).toContain(command);
      expect(calls).toEqual([
        ["launchctl", "bootstrap", "gui/501", "/tmp/test/Library/LaunchAgents/com.patrol.deploy.plist"],
        ["launchctl", "enable", "gui/501/com.patrol.deploy"],
        ["launchctl", "kickstart", "gui/501/com.patrol.deploy"],
        ["launchctl", "disable", "gui/501/com.patrol.deploy"],
        ["launchctl", "kill", "SIGTERM", "gui/501/com.patrol.deploy"],
        ["launchctl", "kickstart", "-k", "gui/501/com.patrol.deploy"],
        ["launchctl", "print", "gui/501/com.patrol.deploy"],
        ["launchctl", "bootout", "gui/501/com.patrol.deploy"],
        ["launchctl", "print", "gui/501/com.patrol.deploy"],
      ]);
      expect(removals).toEqual(["/tmp/test/Library/LaunchAgents/com.patrol.deploy.plist"]);
    } else {
      for (const command of ["daemon-reload", "enable --now", "start", "stop", "restart", "status", "disable --now"])
        expect(commands).toContain(command);
      expect(calls).toEqual([
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "enable", "--now", "patrol-deploy.timer"],
        ["systemctl", "--user", "start", "patrol-deploy.timer"],
        ["systemctl", "--user", "stop", "patrol-deploy.timer"],
        ["systemctl", "--user", "restart", "patrol-deploy.timer"],
        ["systemctl", "--user", "status", "patrol-deploy.timer"],
        ["systemctl", "--user", "disable", "--now", "patrol-deploy.timer"],
        ["systemctl", "--user", "daemon-reload"],
      ]);
      expect(removals).toEqual([
        "/tmp/test/.config/systemd/user/patrol-deploy.service",
        "/tmp/test/.config/systemd/user/patrol-deploy.timer",
      ]);
    }
  }
});

test("auto chooses by the running platform and an unknown platform fails with a clear message", async () => {
  const deps = (calls: string[][]) => ({
    home: "/tmp",
    uid: 1,
    exists: () => false,
    exec: async (args: string[]) => {
      calls.push(args);
      return { code: 0, out: "", err: "" };
    },
    write: async () => {},
    remove: async () => {},
  });
  expect(() => managerFor("unsupported", deps([]))).toThrow("Unsupported platform: unsupported");
  if (process.platform !== "darwin" && process.platform !== "linux") return;
  const calls: string[][] = [];
  await managerFor("auto", deps(calls)).status(unit);
  expect(calls[0]?.[0]).toBe(process.platform === "darwin" ? "launchctl" : "systemctl");
});

test("installing over an existing unit takes it out of the manager first", async () => {
  const calls: string[][] = [];
  const manager = managerFor("darwin", {
    home: "/tmp/test",
    uid: 7,
    exists: () => true,
    exec: async (args) => {
      calls.push(args);
      return { code: args[1] === "print" ? 113 : 0, out: "", err: "" };
    },
    write: async () => {},
    remove: async () => {},
  });
  await manager.install(unit);
  expect(calls).toEqual([
    ["launchctl", "bootout", "gui/7/com.patrol.deploy"],
    ["launchctl", "print", "gui/7/com.patrol.deploy"],
    ["launchctl", "bootstrap", "gui/7", "/tmp/test/Library/LaunchAgents/com.patrol.deploy.plist"],
  ]);
});

test("on launchd the old process finishes stopping before the unit is bootstrapped again", async () => {
  const calls: string[] = [];
  let stillLoaded = 3;
  const manager = managerFor("darwin", {
    home: "/tmp/test",
    uid: 7,
    exists: () => true,
    sleep: async () => {},
    exec: async (args) => {
      calls.push(args[1] ?? "");
      if (args[1] === "print") return { code: stillLoaded-- > 0 ? 0 : 113, out: "", err: "" };
      return { code: 0, out: "", err: "" };
    },
    write: async () => {},
    remove: async () => {},
  });
  await manager.install(unit);
  expect(calls).toEqual(["bootout", "print", "print", "print", "print", "bootstrap"]);
  const stuck = managerFor("darwin", {
    home: "/tmp/test",
    uid: 7,
    exists: () => true,
    sleep: async () => {},
    waitAttempts: 3,
    exec: async () => ({ code: 0, out: "", err: "" }),
    write: async () => {},
    remove: async () => {},
  });
  await expect(stuck.install(unit)).rejects.toThrow("did not stop");
});

test("installed and running answer through the port", async () => {
  for (const platform of ["darwin", "linux"] as const) {
    const calls: string[][] = [];
    const manager = managerFor(platform, {
      home: "/tmp/test",
      uid: 501,
      exists: () => true,
      exec: async (args) => {
        calls.push(args);
        return { code: 0, out: platform === "darwin" ? "state = running" : "active\n", err: "" };
      },
      write: async () => {},
      remove: async () => {},
    });
    expect(manager.installed(unit)).toBe(true);
    await expect(manager.running(unit)).resolves.toBe(true);
    expect(calls).toEqual(
      platform === "darwin"
        ? [["launchctl", "print", "gui/501/com.patrol.deploy"]]
        : [["systemctl", "--user", "is-active", "patrol-deploy.timer"]],
    );
    const down = managerFor(platform, {
      home: "/tmp/test",
      uid: 501,
      exists: () => false,
      exec: async () => ({ code: platform === "darwin" ? 0 : 3, out: "waiting", err: "" }),
      write: async () => {},
      remove: async () => {},
    });
    expect(down.installed(unit)).toBe(false);
    await expect(down.running(unit)).resolves.toBe(false);
  }
});

test("installing over a unit that is already there restarts it on systemd, as bootout and bootstrap do on launchd", async () => {
  for (const existing of [true, false]) {
    const calls: string[][] = [];
    const manager = managerFor("linux", {
      home: "/tmp/test",
      uid: 501,
      exists: () => existing,
      exec: async (args) => {
        calls.push(args);
        return { code: 0, out: "", err: "" };
      },
      write: async () => {},
      remove: async () => {},
    });
    await manager.install(persistent);
    const restarted = calls.some((call) => call.includes("restart"));
    expect([existing, restarted]).toEqual([existing, existing]);
  }
});

test("installing the shell unit writes mode 0600 on darwin and linux", async () => {
  for (const platform of ["darwin", "linux"] as const) {
    const home = mkdtempSync(join(tmpdir(), "patrol-unit-mode-"));
    try {
      const at = layout(home);
      const [shell] = services(at, "/usr/bin/bun");
      if (!shell) throw new Error("Expected shell unit");
      const manager = serviceManager({
        layout: at,
        exec: async () => ({ code: 0, out: "", err: "" }),
        gitEnv: async () => ({}),
        gate: async () => null,
        matrix: () => null,
        uid: 501,
        platform,
      });
      await manager.install(shell);
      const file =
        platform === "darwin"
          ? join(home, "Library/LaunchAgents/com.patrol.shell.plist")
          : join(home, ".config/systemd/user/patrol-shell.service");
      expect(statSync(file).mode & 0o777).toBe(0o600);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }
});
