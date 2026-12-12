/** The units of this installation: described once here, rendered by the platform adapters. None carries a secret. */
import { join } from "node:path";
import type { Layout } from "./layout.ts";
import { serviceName } from "./platform/host.ts";
import type { Unit } from "./platform/manager.ts";

export function services(at: Layout, bun: string): Unit[] {
  const env = { HOME: at.home, PATH: `${join(bun, "..")}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin` };
  const make = (
    name: string,
    command: string,
    args: string[],
    keepAlive: boolean,
    options: { interval?: number; env?: Record<string, string> } = {},
  ): Unit => ({
    name: serviceName(at, name),
    command,
    args,
    env: { ...env, ...options.env },
    workdir: at.home,
    keepAlive,
    runAtLoad: true,
    logs: join(at.logs, `com.patrol.${name}.log`),
    ...(options.interval === undefined ? {} : { interval: options.interval }),
  });
  const shell = join(at.current("patrol"), "apps/shell/src/main.ts");
  const main = join(at.current("patrol"), "deploy/main.ts");
  return [
    make("shell", bun, [shell], true),
    make("deploy", bun, [main, "run-pending"], false, { interval: 60 }),
    // After a restart of the machine the services have to come back.
    make("boot", bun, [main, "boot"], false),
  ];
}
