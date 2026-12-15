import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";

const KERNEL_SRC = join(import.meta.dir, "../../packages/kernel/src");

function sourceFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...sourceFiles(path));
    else if (entry.isFile() && entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) {
      files.push(path);
    }
  }
  return files.sort();
}

// `node:crypto` (createHash) é hashing puro e determinístico — não abre
// arquivo, socket, processo, relógio ou aleatoriedade — por isso é a única
// importação não-relativa permitida no kernel. Todo o resto de `node:*` /
// `bun:*` / fs / path / os / child_process continua proibido (I/O).
const FORBIDDEN: Array<[string, RegExp]> = [
  [
    "an absolute/node/bun import",
    /from\s+["'](?:node:(?!crypto["'])|bun:|fs(?:\/|["'])|path(?:\/|["'])|os(?:\/|["'])|child_process(?:\/|["']))/,
  ],
  ["a non-relative import (except node:crypto)", /from\s+["'](?!\.|node:crypto["'])/],
  ["a side-effect import", /\bimport\s+["']/],
  ["a dynamic import", /\bimport\s*\(/],
  ["a require call", /\brequire\s*\(/],
  ["a Bun global", /\bBun\s*\./],
  ["a process global", /\bprocess\s*\./],
  ["a fetch call", /\bfetch\s*\(/],
  ["a filesystem call", /\b(?:readFile|writeFile|readdir|mkdir|stat|open)\w*\s*\(/],
  ["the clock", /\bDate\s*(?:\.|\(|now)/],
  ["randomness", /\bMath\s*\.\s*random\s*\(/],
];

test("the kernel source tree is scanned and contains the expected pure modules", () => {
  const files = sourceFiles(KERNEL_SRC);
  const names = files.map((file) => relative(KERNEL_SRC, file)).sort();
  expect(names).toContain("workflow.ts");
  expect(names).toContain("commands.ts");
  expect(names).toContain("rounds.ts");
  expect(names).toContain("problems.ts");
  expect(names).toContain("foundation/model.ts");
  expect(names).toContain("foundation/scheduler.ts");
  expect(names.length).toBeGreaterThanOrEqual(6);
});

test("kernel source performs no I/O and imports only relative pure modules", () => {
  for (const file of sourceFiles(KERNEL_SRC)) {
    const source = readFileSync(file, "utf8");
    const name = relative(KERNEL_SRC, file);
    for (const [label, pattern] of FORBIDDEN) {
      expect(source, `${name}: ${label}`).not.toMatch(pattern);
    }
  }
});
