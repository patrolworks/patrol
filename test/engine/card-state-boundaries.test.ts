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
    expect(spec).toContain("applyIntent(");
    expect(cards).toContain("applyIntent(");
  });

  test("the store exposes no moveCard and derives column_name only through columnOf", () => {
    const store = readFileSync(join(STORE_SRC, "store.ts"), "utf8");
    expect(store).not.toMatch(/\bmoveCard\b/);
    expect(store).toContain("columnOf(cursor.state)");
    expect(store).toContain('columnOf("backlog")');
    expect(store).not.toMatch(/update\s+cards\s+set\s+column_name\s*=\s*\?[^?]*state/i);
  });
});
