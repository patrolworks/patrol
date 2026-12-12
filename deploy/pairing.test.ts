import { expect, test } from "bun:test";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { writeFakeModule } from "../contract/module/fakes/index.ts";
import { readManifest } from "../contract/module/manifest.ts";
import { moduleSecretKey, moduleSecretsPath, pairCredentials } from "./credentials.ts";
import { pairModules } from "./pairing.ts";
import { readEnvFile } from "./postgres.ts";
import { fakeMachine, OLD } from "./support.ts";

function setup() {
  const m = fakeMachine();
  const items = (["consumer", "provider-static", "provider-scoped"] as const).map((kind, index) => {
    const id = ["fake-consumer", "fake-static", "fake-scoped"][index] ?? "";
    m.installed(id, OLD);
    const tree = writeFakeModule(kind, m.release(id, OLD));
    const manifest = readManifest(tree);
    return { tree, manifest, url: `http://127.0.0.1:${manifest.listen.port}` };
  });
  const calls: string[] = [];
  const logs: string[] = [];
  m.deps.log = (line) => logs.push(line);
  const original = m.deps.exec;
  m.deps.exec = async (argv, options) => {
    calls.push(argv.join(" "));
    if (argv[0] === "sh" && argv[2]?.includes("fake.ts")) {
      const p = Bun.spawn(argv, {
        cwd: options?.cwd ?? m.home,
        stdin: new TextEncoder().encode(options?.stdin ?? ""),
        stdout: "pipe",
        stderr: "pipe",
      });
      const [out, err, code] = await Promise.all([
        new Response(p.stdout).text(),
        new Response(p.stderr).text(),
        p.exited,
      ]);
      return { out, err, code };
    }
    return original(argv, options);
  };
  return { m, items, calls, logs };
}

test("static and scoped offers pair to the consumer without exposing tokens", async () => {
  const { m, items, calls, logs } = setup();
  const [consumer, provider, scoped] = items;
  if (!consumer || !provider || !scoped) throw new Error("missing fake");
  pairCredentials(m.at, provider.manifest);
  await pairModules(m.deps, items);
  const providerToken =
    readEnvFile(moduleSecretsPath(m.at, provider.manifest.id)).get(moduleSecretKey(provider.manifest.id, "TOKEN")) ??
    "";
  const env = readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id));
  const staticValue = env.get(moduleSecretKey(consumer.manifest.id, "CONTEXT_TOKEN"));
  const scopedValue = env.get(moduleSecretKey(consumer.manifest.id, "TELEMETRY_TOKEN")) ?? "";
  expect(staticValue).toBe(providerToken);
  expect(scopedValue).toContain("fake-grant.fake-consumer.example-host");
  expect(statSync(moduleSecretsPath(m.at, consumer.manifest.id)).mode & 0o777).toBe(0o600);
  expect(calls.join("\n") + logs.join("\n")).not.toContain(providerToken);
  expect(calls.join("\n") + logs.join("\n")).not.toContain(scopedValue);
  const config = readFileSync(join(m.at.configDir, "fake-consumer.yaml"), "utf8");
  expect(config).toContain("fake-context");
  expect(config).toContain("fake-telemetry");
});

test("a provider can arrive after its consumer, rotate, and be removed without touching unrelated secrets", async () => {
  const { m, items } = setup();
  const [consumer, provider] = items;
  if (!consumer || !provider) throw new Error("missing fake");
  await pairModules(m.deps, [consumer]);
  expect(
    readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).has(
      moduleSecretKey(consumer.manifest.id, "CONTEXT_TOKEN"),
    ),
  ).toBe(false);
  pairCredentials(m.at, provider.manifest);
  await pairModules(m.deps, [consumer, provider]);
  const old = readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).get(
    moduleSecretKey(consumer.manifest.id, "CONTEXT_TOKEN"),
  );
  pairCredentials(m.at, provider.manifest, { rotate: true });
  await pairModules(m.deps, [consumer, provider], { forceProvider: provider.manifest.id });
  expect(
    readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).get(
      moduleSecretKey(consumer.manifest.id, "CONTEXT_TOKEN"),
    ),
  ).not.toBe(old);
  await pairModules(m.deps, [consumer]);
  expect(
    readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).has(
      moduleSecretKey(consumer.manifest.id, "CONTEXT_TOKEN"),
    ),
  ).toBe(false);
  expect(readFileSync(join(m.at.configDir, "fake-consumer.yaml"), "utf8")).not.toContain('"fake-context"');
});

test("scoped grants are stable until repositories change or provider rotation", async () => {
  const { m, items } = setup();
  const consumer = items[0];
  const scoped = items[2];
  if (!consumer || !scoped) throw new Error("missing fake");
  await pairModules(m.deps, [consumer, scoped]);
  const key = moduleSecretKey(consumer.manifest.id, "TELEMETRY_TOKEN");
  const first = readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).get(key);
  await pairModules(m.deps, [consumer, scoped]);
  expect(readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).get(key)).toBe(first);
  await pairModules(m.deps, [consumer, scoped], { only: consumer.manifest.id, forceConsumer: consumer.manifest.id });
  const reinstalled = readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).get(key);
  expect(reinstalled).not.toBe(first);
  const { writeFileSync } = await import("node:fs");
  const existing = readFileSync(m.at.config, "utf8");
  writeFileSync(
    m.at.config,
    existing.replace("modules: {}", "  acme/other: { operators: [alice], required_checks: [test] }\nmodules: {}"),
  );
  await pairModules(m.deps, [consumer, scoped]);
  const second = readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).get(key);
  expect(second).not.toBe(reinstalled);
  await pairModules(m.deps, [consumer, scoped], { forceProvider: scoped.manifest.id });
  expect(readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).get(key)).not.toBe(second);
});

test("provider deployment re-pairs and restarts a connected running consumer", async () => {
  const { m, items, calls } = setup();
  const consumer = items[0];
  const provider = items[1];
  if (!consumer || !provider) throw new Error("missing fake");
  const { unitsFor } = await import("./lifecycle.ts");
  const { serviceManager } = await import("./platform/host.ts");
  const { moduleHost } = await import("./machine.ts");
  const unit = unitsFor(m.at, consumer.tree, consumer.manifest)[0];
  if (!unit) throw new Error("missing unit");
  await serviceManager(m.deps).install(unit);
  pairCredentials(m.at, provider.manifest);
  await pairModules(m.deps, [consumer, provider]);
  const afterSetup = calls.length;
  const nextSha = "b".repeat(40);
  writeFakeModule("provider-static", m.release(provider.manifest.id, nextSha));
  await moduleHost(m.deps, provider.manifest.id).install(nextSha);
  expect(calls.slice(afterSetup).some((line) => line.includes("kickstart -k") && line.includes("fake-consumer"))).toBe(
    true,
  );
});

test("rotate and remove a provider reconfigure and restart an installed consumer", async () => {
  const m = fakeMachine();
  const { writeFileSync } = await import("node:fs");
  const { unitsFor } = await import("./lifecycle.ts");
  const { serviceManager } = await import("./platform/host.ts");
  const { rotateModule, removeModule } = await import("./install.ts");
  for (const [id, kind] of [
    ["omnipatrol", "consumer"],
    ["contextpatrol", "provider-static"],
  ] as const) {
    m.installed(id, OLD);
    const tree = writeFakeModule(kind, m.release(id, OLD));
    const path = join(tree, "patrol.module.json");
    const raw = JSON.parse(readFileSync(path, "utf8"));
    raw.id = id;
    raw.config = `${id}.yaml`;
    writeFileSync(path, JSON.stringify(raw));
  }
  const consumer = readManifest(m.at.current("omnipatrol"));
  const provider = readManifest(m.at.current("contextpatrol"));
  const exec = m.deps.exec;
  m.deps.exec = async (argv, options) => {
    if (argv[0] === "sh" && argv[2]?.includes("fake.ts")) {
      const p = Bun.spawn(argv, {
        cwd: options?.cwd ?? m.home,
        stdin: new TextEncoder().encode(options?.stdin ?? ""),
        stdout: "pipe",
        stderr: "pipe",
      });
      const [out, err, code] = await Promise.all([
        new Response(p.stdout).text(),
        new Response(p.stderr).text(),
        p.exited,
      ]);
      return { out, err, code };
    }
    return exec(argv, options);
  };
  const consumerUnit = unitsFor(m.at, m.at.current("omnipatrol"), consumer)[0];
  if (!consumerUnit) throw new Error("missing unit");
  await serviceManager(m.deps).install(consumerUnit);
  pairCredentials(m.at, provider);
  const { installedPairModules } = await import("./pairing.ts");
  await pairModules(m.deps, installedPairModules(m.deps));
  const key = moduleSecretKey(consumer.id, "CONTEXT_TOKEN");
  const before = readEnvFile(moduleSecretsPath(m.at, consumer.id)).get(key);
  const offset = m.lines().length;
  await rotateModule(m.deps, provider.id);
  expect(readEnvFile(moduleSecretsPath(m.at, consumer.id)).get(key)).not.toBe(before);
  expect(
    m
      .lines()
      .slice(offset)
      .some((line) => line.includes("kickstart -k") && line.includes("omnipatrol")),
  ).toBe(true);
  const beforeRemove = m.lines().length;
  await removeModule(m.deps, provider.id);
  expect(readEnvFile(moduleSecretsPath(m.at, consumer.id)).has(key)).toBe(false);
  expect(readFileSync(join(m.at.configDir, "omnipatrol.yaml"), "utf8")).not.toContain('"fake-context"');
  expect(
    m
      .lines()
      .slice(beforeRemove)
      .some((line) => line.includes("kickstart -k") && line.includes("omnipatrol")),
  ).toBe(true);
});

test("installing consumer and provider in either order connects them", async () => {
  const { writeFileSync } = await import("node:fs");
  const { firstInstall } = await import("./install.ts");
  for (const order of [
    ["omnipatrol", "contextpatrol"],
    ["contextpatrol", "omnipatrol"],
    ["omnipatrol", "tracepatrol"],
    ["tracepatrol", "omnipatrol"],
  ] as const) {
    let postgres = false;
    const m = fakeMachine((line) => {
      if (line.includes("run --detach") && line.includes("patrol-postgres")) postgres = true;
      if (/^(container|docker) inspect patrol-postgres$/.test(line))
        return postgres
          ? {
              out: JSON.stringify([
                { configuration: { labels: { "patrol.prefix": "patrol" } }, status: { state: "running" } },
              ]),
            }
          : { code: 1, err: "not found" };
      return line.includes("rev-parse refs/heads/main") ? { out: `${OLD}\n` } : undefined;
    });
    const previous = m.deps.exec;
    m.deps.exec = async (argv, options) => {
      const result = await previous(argv, options);
      if (argv[0] === "git" && argv[1] === "-C" && argv[3] === "checkout") {
        const tree = argv[2] ?? "";
        const id = tree.split("/").at(-2);
        if (id === "omnipatrol" || id === "contextpatrol" || id === "tracepatrol") {
          writeFakeModule(
            id === "omnipatrol" ? "consumer" : id === "contextpatrol" ? "provider-static" : "provider-scoped",
            tree,
          );
          const path = join(tree, "patrol.module.json");
          const raw = JSON.parse(readFileSync(path, "utf8"));
          raw.id = id;
          raw.config = `${id}.yaml`;
          writeFileSync(path, JSON.stringify(raw));
        }
      }
      if (argv[0] === "sh" && argv[2]?.includes("fake.ts")) {
        const p = Bun.spawn(argv, {
          cwd: options?.cwd ?? m.home,
          stdin: new TextEncoder().encode(options?.stdin ?? ""),
          stdout: "pipe",
          stderr: "pipe",
        });
        const [out, err, code] = await Promise.all([
          new Response(p.stdout).text(),
          new Response(p.stderr).text(),
          p.exited,
        ]);
        return { out, err, code };
      }
      return result;
    };
    await firstInstall(m.deps, "/usr/bin/bun", [order[0]]);
    await firstInstall(m.deps, "/usr/bin/bun", [order[1]]);
    const scoped = order[0] === "tracepatrol" || order[1] === "tracepatrol";
    const value = readEnvFile(moduleSecretsPath(m.at, "omnipatrol")).get(
      moduleSecretKey("omnipatrol", scoped ? "TELEMETRY_TOKEN" : "CONTEXT_TOKEN"),
    );
    expect(value).toBeTruthy();
    if (scoped) expect(value).toContain("fake-grant.omnipatrol.example-host");
    else
      expect(value).toBe(
        readEnvFile(moduleSecretsPath(m.at, "contextpatrol")).get(moduleSecretKey("contextpatrol", "TOKEN")),
      );
  }
}, 30000);

test("an upgrade that removes an offer disconnects its consumer", async () => {
  const { m, items } = setup();
  const consumer = items[0];
  const provider = items[1];
  if (!consumer || !provider) throw new Error("missing fake");
  pairCredentials(m.at, provider.manifest);
  await pairModules(m.deps, [consumer, provider]);
  const { writeFileSync } = await import("node:fs");
  const nextSha = "c".repeat(40);
  const tree = writeFakeModule("provider-static", m.release(provider.manifest.id, nextSha));
  const path = join(tree, "patrol.module.json");
  const next = JSON.parse(readFileSync(path, "utf8"));
  delete next.offers;
  writeFileSync(path, JSON.stringify(next));
  const { moduleHost } = await import("./machine.ts");
  await moduleHost(m.deps, provider.manifest.id).install(nextSha);
  expect(
    readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).has(
      moduleSecretKey(consumer.manifest.id, "CONTEXT_TOKEN"),
    ),
  ).toBe(false);
});

test("deploy generates a newly introduced static offer credential", async () => {
  const { m, items } = setup();
  const consumer = items[0];
  const provider = items[1];
  if (!consumer || !provider) throw new Error("missing fake");
  const { writeFileSync } = await import("node:fs");
  const oldPath = join(provider.tree, "patrol.module.json");
  const old = JSON.parse(readFileSync(oldPath, "utf8"));
  delete old.offers;
  delete old.credentials;
  writeFileSync(oldPath, JSON.stringify(old));
  const nextSha = "d".repeat(40);
  writeFakeModule("provider-static", m.release(provider.manifest.id, nextSha));
  const { moduleHost } = await import("./machine.ts");
  await moduleHost(m.deps, provider.manifest.id).install(nextSha);
  const token = readEnvFile(moduleSecretsPath(m.at, provider.manifest.id)).get(
    moduleSecretKey(provider.manifest.id, "TOKEN"),
  );
  expect(token).toBeTruthy();
  expect(
    readEnvFile(moduleSecretsPath(m.at, consumer.manifest.id)).get(
      moduleSecretKey(consumer.manifest.id, "CONTEXT_TOKEN"),
    ),
  ).toBe(token);
});

test("a refused grant names the provider and says why", async () => {
  const { m, items } = setup();
  const original = m.deps.exec;
  m.deps.exec = async (argv, options) =>
    argv[0] === "sh" && argv[2]?.includes("grant")
      ? { out: "", err: "tracepatrol admin: scope patrol-acme_web: permission denied\n", code: 3 }
      : original(argv, options);
  const [, provider] = items;
  if (!provider) throw new Error("missing fake");
  pairCredentials(m.at, provider.manifest);
  await expect(pairModules(m.deps, items)).rejects.toThrow(
    "Grant fake-scoped for fake-consumer (fake-telemetry) failed: tracepatrol admin: scope patrol-acme_web: permission denied",
  );
});
