import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { type ModulesJson, matrixProblem } from "./matrix.ts";

const MODULES: ModulesJson = {
  release: { name: "1.0.0", contracts: { trace: "1", context: "1", correlation: "1" }, modules: {} },
  omnipatrol: {
    correlation: "docs/correlation.md",
    contract: { version: "contract/version" },
    contextContract: "context/contract",
  },
  tracepatrol: { correlation: "docs/correlation.md", contract: { version: "contract/version" } },
  contextpatrol: { correlation: "docs/correlation.md", contextContract: "contract/contextpatrol" },
};

const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function checkout(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "matrix-"));
  made.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const correlation = (version: string) => `# Correlation\n\n**Version:** ${version}\n`;

describe("the v1 matrix", () => {
  test("a module with the release contracts passes", () => {
    const root = checkout({
      "contract/version": "1\n",
      "context/contract/version": "1\n",
      "docs/correlation.md": correlation("1"),
    });
    expect(matrixProblem("omnipatrol", root, MODULES)).toBeNull();
  });

  test("a module with trace contract 2 is refused with module, contract and both versions", () => {
    const root = checkout({
      "contract/version": "2\n",
      "context/contract/version": "1\n",
      "docs/correlation.md": correlation("1"),
    });
    expect(matrixProblem("omnipatrol", root, MODULES)).toBe(
      "omnipatrol carries trace contract 2, release 1.0.0 needs 1",
    );
  });

  test("a contract the module does not carry is not required", () => {
    const root = checkout({ "contract/version": "1\n", "docs/correlation.md": correlation("1") });
    expect(matrixProblem("tracepatrol", root, MODULES)).toBeNull();
  });

  test("a version file that is missing is refused, and a module outside the matrix is not checked", () => {
    const root = checkout({ "docs/correlation.md": correlation("1") });
    expect(matrixProblem("tracepatrol", root, MODULES)).toBe(
      "tracepatrol carries trace contract none, release 1.0.0 needs 1",
    );
    expect(matrixProblem("patrol", root, MODULES)).toBeNull();
  });

  test("a correlation version that differs is refused", () => {
    const root = checkout({
      "contract/contextpatrol/version": "1\n",
      "docs/correlation.md": correlation("2"),
    });
    expect(matrixProblem("contextpatrol", root, MODULES)).toBe(
      "contextpatrol carries correlation contract 2, release 1.0.0 needs 1",
    );
  });
});
