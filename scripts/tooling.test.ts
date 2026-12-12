import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const tooling = (name: string) => readFileSync(join(root, "tooling", name), "utf8");

test("the tooling directory carries the four files the family shares", () => {
  for (const name of [".gitignore", "biome.json", "ci.yml", "tsconfig.base.json"]) {
    expect([name, tooling(name).length > 0]).toEqual([name, true]);
  }
});

test("the model CI runs lint, test and build, and only reads", () => {
  const ci = tooling("ci.yml");
  expect([...ci.matchAll(/^ {2}([a-z-]+):\n {4}(?:runs-on|name):/gm)].map((match) => match[1])).toEqual([
    "test",
    "hostile-host",
  ]);
  // The suite is split by directory, on both architectures, and the work that does not divide is in the second shard.
  expect(ci).toContain("shard: [1, 2]");
  expect(ci).toContain("os: [ubuntu-24.04, ubuntu-24.04-arm]");
  expect(ci).toContain("bun scripts/ci/shards.ts ${{ matrix.shard }}");
  expect(ci).toContain("bun run typecheck");
  // The hostile host job takes the ports a developer's machine answers on, and runs the suite with an empty HOME.
  expect(ci).toContain("bun scripts/ci/hostile-host.ts");
  expect(ci).toContain("permissions:\n  contents: read\n");
  expect(ci).not.toContain("pull_request_target");
  for (const action of [...ci.matchAll(/uses:\s*(\S+)/g)].map((match) => match[1]!)) {
    expect(action).toMatch(/@[0-9a-f]{40}$/);
  }
});

test("the model CI runs on a hosted Ubuntu with Docker and needs no secret of the repository", () => {
  const ci = tooling("ci.yml");
  expect(ci).toContain("runs-on: ubuntu-24.04");
  expect(ci).not.toContain("self-hosted");
  expect(ci).not.toContain("macos");
  expect([...ci.matchAll(/\$\{\{\s*secrets\./g)]).toEqual([]);
  expect(ci).toContain("persist-credentials: false");
  // A disposable PostgreSQL of the runner's own, the same URL every module's suite reads.
  expect(ci).toContain("PATROL_TEST_POSTGRES_URL: postgres://postgres@127.0.0.1:5432/postgres");
  // The family's macOS runner is the private lane, and a module takes no copy of it.
  const registry = JSON.parse(readFileSync(join(root, "modules.json"), "utf8")) as {
    tooling: { files: Record<string, string> };
  };
  expect(Object.values(registry.tooling.files)).not.toContain(".github/workflows/ci-macos.yml");
});

test("the family shares one Biome schema and one strict TypeScript base", () => {
  const biome = JSON.parse(tooling("biome.json")) as { $schema: string; formatter: { lineWidth: number } };
  expect(biome.$schema).toContain("2.6.9");
  expect(biome.formatter.lineWidth).toBe(120);
  const typescript = JSON.parse(tooling("tsconfig.base.json")) as {
    compilerOptions: Record<string, unknown>;
  };
  for (const flag of [
    "strict",
    "noUncheckedIndexedAccess",
    "exactOptionalPropertyTypes",
    "noImplicitOverride",
    "noFallthroughCasesInSwitch",
    "noEmit",
  ]) {
    expect([flag, typescript.compilerOptions[flag]]).toEqual([flag, true]);
  }
});
