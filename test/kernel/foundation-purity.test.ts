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

/**
 * The kernel is pure and imports only relative modules, plus the exact statement
 * `import { createHash } from "node:crypto"` for deterministic hashing. Aliases, defaults, namespaces,
 * other crypto APIs, promises, runtime globals, filesystem modules, `require` and dynamic imports are refused.
 * The predicate is exported so negative probes can be applied to strings without creating bad kernel files.
 */
export function purityViolations(source: string): string[] {
  const violations: string[] = [];
  const importFrom = /\bimport\s+((?:type\s+)?[\s\S]*?)\s+from\s+["']([^"']+)["']/g;
  for (const match of source.matchAll(importFrom)) {
    const clause = (match[1] ?? "").trim();
    const specifier = match[2] ?? "";
    if (specifier.startsWith(".")) continue;
    if (specifier === "node:crypto") {
      if (!/^\{\s*createHash\s*\}$/.test(clause)) {
        violations.push("node:crypto import must be exactly { createHash }");
      }
      continue;
    }
    violations.push(`disallowed import ${specifier}`);
  }

  const withoutAllowedImport = source.replace(
    /import\s*\{\s*createHash\s*\}\s*from\s*["']node:crypto["'];?/g,
    "",
  );
  if (/\b(?:node:|bun:)/.test(withoutAllowedImport)) {
    violations.push("disallowed node:/bun: reference");
  }
  if (/\bimport\s+["']/.test(source)) violations.push("side-effect import");
  if (/\bimport\s*\(/.test(source)) violations.push("dynamic import");
  if (/\brequire\s*\(/.test(source)) violations.push("require call");
  if (/\b(?:randomUUID|randomBytes|getRandomValues)\b/.test(source)) {
    violations.push("random crypto API");
  }
  if (/\bcrypto\s*\./.test(source)) violations.push("crypto value access");
  if (/\bBun\s*\./.test(source)) violations.push("Bun global");
  if (/\bprocess\s*\./.test(source)) violations.push("process global");
  if (/\bDeno\s*\./.test(source)) violations.push("Deno global");
  if (/\bfetch\s*\(/.test(source)) violations.push("fetch call");
  if (/\b(?:readFile|writeFile|readdir|mkdir|stat|open)\w*\s*\(/.test(source)) {
    violations.push("filesystem call");
  }
  if (/\bDate\s*(?:\.|\(|now)/.test(source)) violations.push("clock access");
  if (/\bMath\s*\.\s*random\s*\(/.test(source)) violations.push("Math.random");
  return violations;
}

test("the purity predicate allows only the exact createHash import and relative imports", () => {
  expect(
    purityViolations(
      'import { createHash } from "node:crypto";\nimport { value } from "./helper.ts";\nexport const h = createHash;',
    ),
  ).toEqual([]);
  expect(purityViolations('import type { X } from "./types.ts";\nexport type Y = X;\n')).toEqual(
    [],
  );
  const rejected: Array<[string, string]> = [
    ["alias", 'import { createHash as hash } from "node:crypto";'],
    ["default", 'import crypto from "node:crypto";'],
    ["namespace", 'import * as crypto from "node:crypto";'],
    ["type-only crypto", 'import type { createHash } from "node:crypto";'],
    ["randomUUID", 'import { randomUUID } from "node:crypto";'],
    ["randomBytes", 'import { randomBytes } from "node:crypto";'],
    ["getRandomValues", 'import { getRandomValues } from "node:crypto";'],
    ["crypto promises", 'import { createHash } from "node:crypto/promises";'],
    ["global crypto", "export const v = crypto.getRandomValues(new Uint8Array(1));"],
    ["globalThis crypto", "export const v = globalThis.crypto.getRandomValues(new Uint8Array(1));"],
    ["node:fs", 'import { readFileSync } from "node:fs";'],
    ["node:path", 'import { join } from "node:path";'],
    ["node:os", 'import { tmpdir } from "node:os";'],
    ["node:child_process", 'import { spawn } from "node:child_process";'],
    ["bun", 'import { spawn } from "bun";'],
    ["require", 'const fs = require("node:fs");'],
    ["dynamic import", 'const fs = await import("node:fs");'],
    ["side-effect import", 'import "node:fs";'],
    ["plain fs", 'import { x } from "fs";'],
    ["process", "export const cwd = process.cwd();"],
  ];
  for (const [label, source] of rejected) {
    expect(purityViolations(source).length, label).toBeGreaterThan(0);
  }
});

test("the kernel source tree is scanned and contains the expected pure modules", () => {
  const files = sourceFiles(KERNEL_SRC);
  const names = files.map((file) => relative(KERNEL_SRC, file)).sort();
  expect(names).toContain("workflow.ts");
  expect(names).toContain("commands.ts");
  expect(names).toContain("rounds.ts");
  expect(names).toContain("problems.ts");
  expect(names).toContain("foundation/model.ts");
  expect(names).toContain("foundation/scheduler.ts");
  expect(names).toContain("rubrics.ts");
  expect(names.length).toBeGreaterThanOrEqual(7);
});

test("kernel source performs no I/O and imports only relative pure modules plus exact createHash", () => {
  for (const file of sourceFiles(KERNEL_SRC)) {
    const source = readFileSync(file, "utf8");
    const name = relative(KERNEL_SRC, file);
    expect(purityViolations(source), name).toEqual([]);
  }
});
