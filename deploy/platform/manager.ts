/** One unit, described once; each adapter renders and commands it for the platform it knows. No unit carries a secret. */
import { join } from "node:path";

export type Unit = {
  name: string;
  command: string;
  args: string[];
  env: Record<string, string>;
  workdir: string;
  keepAlive: boolean;
  runAtLoad: boolean;
  interval?: number;
  logs: string;
};

export type Execution = (args: string[]) => Promise<{ code: number; out: string; err: string }>;

export type ServiceManager = {
  install(unit: Unit): Promise<void>;
  start(unit: Unit): Promise<void>;
  stop(unit: Unit): Promise<void>;
  restart(unit: Unit): Promise<void>;
  status(unit: Unit): Promise<string>;
  remove(unit: Unit): Promise<void>;
  installed(unit: Unit): boolean;
  running(unit: Unit): Promise<boolean>;
};

export type ManagerDeps = {
  home: string;
  uid: number;
  exec: Execution;
  exists(path: string): boolean;
  write(path: string, contents: string): Promise<void>;
  remove(path: string): Promise<void>;
  /** A unit that is stopping gets this many checks, `sleep` apart, before an install gives up. */
  sleep?: (ms: number) => Promise<void>;
  waitAttempts?: number;
};

const label = (unit: Unit) => `com.patrol.${unit.name}`;
const serviceName = (unit: Unit) => `patrol-${unit.name}`;

/** The environment is isolated: `/usr/bin/env -i` and the values the unit describes, nothing of the caller's. */
const program = (unit: Unit) => [
  "/usr/bin/env",
  "-i",
  ...Object.entries(unit.env).map(([key, value]) => `${key}=${value}`),
  unit.command,
  ...unit.args,
];

const xml = (text: string) =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/** Quoting for systemd files: `%` is a specifier, `"` and `\` end or start escapes, a newline would break the line. */
const quote = (text: string) =>
  `"${text.replaceAll("\\", "\\\\").replaceAll('"', '\\"').replaceAll("%", "%%").replaceAll("\n", "\\n")}"`;

function valid(unit: Unit): void {
  if (!/^[a-z][a-z0-9-]*$/.test(unit.name)) throw new Error("Invalid service name");
  if (unit.interval !== undefined && (!Number.isInteger(unit.interval) || unit.interval < 1))
    throw new Error("Invalid interval");
  for (const [key, value] of Object.entries(unit.env)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || /[\r\n\0]/.test(value)) throw new Error("Invalid environment");
  }
  for (const value of [unit.command, unit.workdir, unit.logs, ...unit.args]) {
    if (/[\r\n\0]/.test(value)) throw new Error("Invalid service value");
  }
}

/** The launch agent of the user: no `sudo`, so a deploy can restart what it installs. */
export function renderLaunchd(unit: Unit): string {
  valid(unit);
  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    "<dict>",
    `<key>Label</key><string>${xml(label(unit))}</string>`,
    `<key>ProgramArguments</key><array>${program(unit)
      .map((value) => `<string>${xml(value)}</string>`)
      .join("")}</array>`,
    `<key>WorkingDirectory</key><string>${xml(unit.workdir)}</string>`,
    `<key>RunAtLoad</key><${unit.runAtLoad}/>`,
  ];
  if (unit.keepAlive) lines.push("<key>KeepAlive</key><true/>", "<key>ThrottleInterval</key><integer>30</integer>");
  if (unit.interval !== undefined) lines.push(`<key>StartInterval</key><integer>${unit.interval}</integer>`);
  lines.push(
    "<key>Umask</key><integer>63</integer>",
    `<key>StandardOutPath</key><string>${xml(unit.logs)}</string>`,
    `<key>StandardErrorPath</key><string>${xml(unit.logs)}</string>`,
    "</dict>",
    "</plist>",
  );
  return `${lines.join("\n")}\n`;
}

/** A unit of the user manager: never system-wide, and nothing assumes `sudo`. */
export function renderSystemd(unit: Unit): { service: string; timer: string | null } {
  valid(unit);
  const service = [
    "[Unit]",
    `Description=Patrol ${unit.name}`,
    "[Service]",
    "Type=simple",
    `WorkingDirectory=${quote(unit.workdir)}`,
    `ExecStart=${program(unit).map(quote).join(" ")}`,
    ...(unit.keepAlive ? ["Restart=always", "RestartSec=30"] : []),
    "UMask=0077",
    `StandardOutput=append:${unit.logs}`,
    `StandardError=append:${unit.logs}`,
    "[Install]",
    "WantedBy=default.target",
  ].join("\n");
  const timer =
    unit.interval === undefined
      ? null
      : [
          "[Unit]",
          `Description=Patrol ${unit.name} timer`,
          "[Timer]",
          ...(unit.runAtLoad ? ["OnBootSec=1s"] : []),
          `OnUnitActiveSec=${unit.interval}s`,
          `Unit=${serviceName(unit)}.service`,
          "[Install]",
          "WantedBy=timers.target",
        ].join("\n");
  return { service: `${service}\n`, timer: timer === null ? null : `${timer}\n` };
}

/** `auto` chooses by the running platform; there is no guess from versions or names. */
export function managerFor(platform: string, deps: ManagerDeps): ServiceManager {
  const selected = platform === "auto" ? process.platform : platform;
  if (selected !== "darwin" && selected !== "linux") throw new Error(`Unsupported platform: ${selected}`);
  const mac = selected === "darwin";
  const path = (unit: Unit, kind: string) =>
    mac
      ? join(deps.home, "Library/LaunchAgents", `${label(unit)}.plist`)
      : join(deps.home, ".config/systemd/user", `${serviceName(unit)}.${kind}`);
  const target = (unit: Unit) =>
    mac
      ? `gui/${deps.uid}/${label(unit)}`
      : `${serviceName(unit)}.${unit.interval === undefined ? "service" : "timer"}`;
  const call = async (...argv: string[]) => {
    const result = await deps.exec([mac ? "launchctl" : "systemctl", ...(mac ? [] : ["--user"]), ...argv]);
    if (result.code !== 0) throw new Error("Service manager command failed");
    return result.out;
  };
  /** `bootout` returns before the process is gone: a supervisor that stops a container takes seconds, and a `bootstrap` in that window fails and leaves the unit unloaded. */
  const stopped = async (unit: Unit) => {
    const attempts = deps.waitAttempts ?? 60;
    const sleep = deps.sleep ?? ((ms: number) => Bun.sleep(ms));
    for (let attempt = 0; attempt < attempts; attempt++) {
      if ((await deps.exec(["launchctl", "print", target(unit)])).code !== 0) return;
      await sleep(1000);
    }
    throw new Error(`${unit.name} did not stop`);
  };
  return {
    async install(unit) {
      valid(unit);
      if (mac) {
        if (deps.exists(path(unit, "plist"))) {
          await deps.exec(["launchctl", "bootout", target(unit)]);
          await stopped(unit);
        }
        await deps.write(path(unit, "plist"), renderLaunchd(unit));
        await call("bootstrap", `gui/${deps.uid}`, path(unit, "plist"));
      } else {
        const files = renderSystemd(unit);
        // A unit that was already there keeps running its old process until it is restarted, as launchd's bootout does.
        const replaced = deps.exists(path(unit, "service"));
        await deps.write(path(unit, "service"), files.service);
        if (files.timer) await deps.write(path(unit, "timer"), files.timer);
        await call("daemon-reload");
        if (unit.runAtLoad) await call("enable", "--now", target(unit));
        if (replaced) await call("restart", target(unit));
      }
    },
    async start(unit) {
      valid(unit);
      if (mac) {
        await call("enable", target(unit));
        await call("kickstart", target(unit));
      } else await call("start", target(unit));
    },
    async stop(unit) {
      valid(unit);
      if (mac) {
        await call("disable", target(unit));
        await call("kill", "SIGTERM", target(unit));
      } else await call("stop", target(unit));
    },
    async restart(unit) {
      valid(unit);
      await call(mac ? "kickstart" : "restart", ...(mac ? ["-k"] : []), target(unit));
    },
    async status(unit) {
      valid(unit);
      return call(mac ? "print" : "status", target(unit));
    },
    async remove(unit) {
      valid(unit);
      await call(mac ? "bootout" : "disable", ...(mac ? [] : ["--now"]), target(unit));
      if (mac) await stopped(unit);
      await deps.remove(path(unit, "service"));
      if (!mac && unit.interval !== undefined) await deps.remove(path(unit, "timer"));
      if (!mac) await call("daemon-reload");
    },
    installed(unit) {
      valid(unit);
      return deps.exists(mac ? path(unit, "plist") : path(unit, unit.interval === undefined ? "service" : "timer"));
    },
    async running(unit) {
      valid(unit);
      const result = await deps.exec(
        mac ? ["launchctl", "print", target(unit)] : ["systemctl", "--user", "is-active", target(unit)],
      );
      return result.code === 0 && (mac ? result.out.includes("state = running") : result.out.trim() === "active");
    },
  };
}
