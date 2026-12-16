import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";

const ENGINE_SRC = join(import.meta.dir, "../../packages/engine/src");
const STORE_SRC = join(import.meta.dir, "../../packages/store/src");

function sourceFiles(
  dir: string,
  exclude: readonly string[] = [],
): Array<{ name: string; source: string }> {
  const files: Array<{ name: string; source: string }> = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith(".ts") || entry.name.endsWith(".test.ts")) continue;
    const name = relative(dir, join(dir, entry.name));
    if (exclude.includes(name)) continue;
    files.push({ name, source: readFileSync(join(dir, entry.name), "utf8") });
  }
  return files.sort((left, right) => left.name.localeCompare(right.name));
}

describe("card-state boundaries", () => {
  test("the engine has no moveCard, checkState, transition helper or direct card UPDATE", () => {
    const engineFiles = sourceFiles(ENGINE_SRC);
    expect(engineFiles.map((file) => file.name)).toContain("spec.ts");
    expect(engineFiles.map((file) => file.name)).toContain("cards.ts");
    expect(engineFiles.map((file) => file.name)).toContain("commands.ts");
    for (const file of engineFiles) {
      expect(file.source, `${file.name} moveCard`).not.toMatch(/\bmoveCard\b/);
      expect(file.source, `${file.name} checkState`).not.toMatch(/\bcheckState\s*\(/);
      expect(file.source, `${file.name} transition`).not.toMatch(/\btransition\s*\(/);
      expect(file.source, `${file.name} direct update`).not.toMatch(/\bupdate\s+cards\b/i);
      expect(file.source, `${file.name} inline cursor`).not.toMatch(
        /transitionCard\([^;\n]*\{\s*state\s*:/,
      );
    }
    const spec = engineFiles.find((file) => file.name === "spec.ts")?.source ?? "";
    const cards = engineFiles.find((file) => file.name === "cards.ts")?.source ?? "";
    const commands = engineFiles.find((file) => file.name === "commands.ts")?.source ?? "";
    expect(spec).toContain("applyIntent(");
    expect(cards).toContain("applyIntent(");
    expect(commands).toContain("applyIntent(");
  });

  test("implementation and tests avoid out-of-tree or extension-module citations", () => {
    const dirs = [
      join(import.meta.dir, "../../packages/engine/src"),
      join(import.meta.dir, "../../packages/kernel/src"),
      join(import.meta.dir, "../../packages/store/src"),
      join(import.meta.dir, "../../apps/cli/src"),
      join(import.meta.dir, "../engine"),
      join(import.meta.dir, "../store"),
      join(import.meta.dir, "../kernel"),
      join(import.meta.dir, "../cli"),
    ];
    const forbidden =
      /patrolworks-archive|\barchive\b|\blegacy\b|reference\/|omnipatrol|tracepatrol|contextpatrol/i;
    for (const dir of dirs) {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (!entry.isFile() || !entry.name.endsWith(".ts")) continue;
        if (entry.name === "card-state-boundaries.test.ts") continue;
        const source = readFileSync(join(dir, entry.name), "utf8");
        expect(source, `${dir}/${entry.name}`).not.toMatch(forbidden);
      }
    }
  });

  test("the store exposes no moveCard and derives column_name only through columnOf", () => {
    const store = readFileSync(join(STORE_SRC, "store.ts"), "utf8");
    expect(store).not.toMatch(/\bmoveCard\b/);
    expect(store).toContain("columnOf(cursor.state)");
    expect(store).toContain('columnOf("backlog")');
    expect(store).not.toMatch(/update\s+cards\s+set\s+column_name\s*=\s*\?[^?]*state/i);
  });
});
