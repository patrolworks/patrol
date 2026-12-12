import { expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { GENERATED_HEADER, parsePatrolConfig } from "../contract/config/config.ts";
import { writeFakeModule } from "../contract/module/fakes/index.ts";
import { readManifest } from "../contract/module/manifest.ts";
import { buildConfigureInput, configureModule, configureRelease, resolveIntegrations } from "./configure.ts";
import { fakeMachine } from "./support.ts";

const config = parsePatrolConfig(
  parse(readFileSync(join(import.meta.dir, "../contract/config/example.yaml"), "utf8")),
  "/home/example",
);
for (const id of ["omnipatrol", "tracepatrol", "contextpatrol"]) {
  test(`configure input agrees with ${id} fixture`, () => {
    const fixture = JSON.parse(
      readFileSync(join(import.meta.dir, `../contract/config/fixtures/${id}.input.json`), "utf8"),
    );
    expect(buildConfigureInput(id, config, fixture.installed, fixture.integrations)).toEqual(fixture);
  });
}

test("configure runs a fake on stdin and writes private deterministic output", async () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-configure-"));
  const tree = writeFakeModule("consumer", join(dir, "tree"));
  const target = join(dir, "fake-consumer.yaml");
  const input = buildConfigureInput("fake-consumer", config, {}, {});
  const exec = async (argv: string[], options?: { cwd?: string; stdin?: string }) => {
    const child = Bun.spawn(argv, {
      cwd: options?.cwd ?? tree,
      stdin: new TextEncoder().encode(options?.stdin ?? ""),
      stdout: "pipe",
      stderr: "pipe",
    });
    const [out, err, code] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ]);
    return { out, err, code };
  };
  await configureModule(exec, tree, target, input);
  const first = readFileSync(target, "utf8");
  expect(first.startsWith(`${GENERATED_HEADER}\n`)).toBe(true);
  expect(parse(first)).toEqual(input);
  expect(statSync(target).mode & 0o777).toBe(0o600);
  const modified = statSync(target).mtimeMs;
  await configureModule(exec, tree, target, input);
  expect(readFileSync(target, "utf8")).toBe(first);
  expect(statSync(target).mtimeMs).toBe(modified);
  chmodSync(target, 0o644);
  await configureModule(exec, tree, target, input);
  expect(statSync(target).mode & 0o777).toBe(0o600);
});

test("integration addresses and secret variable names come from the installed manifests", () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-offers-"));
  const consumer = readManifest(writeFakeModule("consumer", join(dir, "consumer")));
  const provider = readManifest(writeFakeModule("provider-static", join(dir, "provider")));
  const found = resolveIntegrations(consumer, [{ manifest: provider, url: "http://127.0.0.1:3901" }]);
  expect(found).toEqual({
    "fake-context": {
      provider: "fake-static",
      urls: { mcp: "http://127.0.0.1:3901/mcp" },
      secret_env: "PATROL_FAKE_CONSUMER_CONTEXT_TOKEN",
    },
  });
  expect(() =>
    resolveIntegrations(consumer, [
      { manifest: provider, url: "http://127.0.0.1:3901" },
      { manifest: provider, url: "http://127.0.0.1:3902" },
    ]),
  ).toThrow("Multiple providers");
});

test("a release configures a fake module with installed address before its lifecycle", async () => {
  const machine = fakeMachine();
  const tree = writeFakeModule("consumer", join(machine.home, "fake"));
  machine.deps.exec = async (argv, options) => {
    const child = Bun.spawn(argv, {
      cwd: options?.cwd ?? tree,
      stdin: new TextEncoder().encode(options?.stdin ?? ""),
      stdout: "pipe",
      stderr: "pipe",
    });
    const [out, err, code] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ]);
    return { out, err, code };
  };
  const target = join(machine.at.configDir, "fake-consumer.yaml");
  await configureRelease(machine.deps, tree, "http://127.0.0.1:3904");
  const first = readFileSync(target, "utf8");
  expect(first.startsWith(`${GENERATED_HEADER}\n`)).toBe(true);
  expect(parse(first).installed).toEqual({ "fake-consumer": { url: "http://127.0.0.1:3904" } });
  await configureRelease(machine.deps, tree, "http://127.0.0.1:3904");
  expect(readFileSync(target, "utf8")).toBe(first);
});
