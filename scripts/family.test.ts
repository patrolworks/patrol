import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";

const read = (path: string) => readFileSync(path, "utf8");
test("Patrol follows the shared family tooling and root scripts", () => {
  const pkg = JSON.parse(read("package.json"));
  expect(pkg.name).toBe("patrol");
  expect(pkg.type).toBe("module");
  expect(pkg.version).toBe("1.0.0");
  expect(pkg.scripts.test).toContain("bun test --timeout 30000");
  for (const path of ["deploy/package.json", "apps/shell/package.json"]) {
    const scripts = JSON.parse(read(path)).scripts;
    expect(scripts.test).toContain("bun test --timeout 30000");
    expect(scripts.check).toContain("bun test --timeout 30000");
  }
  for (const name of ["typecheck", "lint", "format", "test", "build", "check:secrets", "check"])
    expect(pkg.scripts[name]).toBeTruthy();
  for (const [source, destination] of [
    ["tooling/biome.json", "biome.json"],
    ["tooling/tsconfig.base.json", "tsconfig.base.json"],
    ["tooling/.gitignore", ".gitignore"],
    ["tooling/ci.yml", ".github/workflows/ci.yml"],
  ] as const)
    expect(read(destination)).toBe(read(source));
  for (const name of ["architecture", "operations", "security", "correlation", "contract"])
    expect(read(`docs/${name}.md`)).toBeTruthy();
  for (const section of ["## Commands", "## Where each change goes", "## Rules"])
    expect(read("AGENTS.md")).toContain(section);
  expect(read("CLAUDE.md").trim()).toBe("@AGENTS.md");
});

const marker = ["biome", "ignore"].join("-");
const tracked = (pattern: RegExp) =>
  Bun.spawnSync(["git", "ls-files"])
    .stdout.toString()
    .split("\n")
    .filter((path) => pattern.test(path));

test("no tsconfig switches off a flag of the family base", () => {
  const base = JSON.parse(read("tooling/tsconfig.base.json")).compilerOptions as Record<string, unknown>;
  const strict = Object.entries(base).filter(([, value]) => value === true);
  for (const path of tracked(/(^|\/)tsconfig[^/]*\.json$/)) {
    const options = (JSON.parse(read(path)).compilerOptions ?? {}) as Record<string, unknown>;
    for (const [flag] of strict) expect([path, flag, options[flag]]).not.toEqual([path, flag, false]);
  }
});

test("every Biome suppression says why, and nobody suppresses a rule for a whole file", () => {
  for (const path of tracked(/\.(ts|tsx)$/)) {
    for (const [index, line] of read(path).split("\n").entries()) {
      if (!line.includes(marker)) continue;
      const where = `${path}:${index + 1}`;
      expect([where, line.includes(`${marker}-all`)]).toEqual([where, false]);
      const reason = line.split(new RegExp(`${marker}\\s+\\S+:`))[1]?.trim() ?? "";
      expect([where, reason.length >= 15]).toEqual([where, true]);
      expect([where, /preserve this existing behavior/i.test(reason)]).toEqual([where, false]);
    }
  }
});
