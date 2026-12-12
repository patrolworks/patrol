import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { suiteTimeout } from "./suite.ts";

test("the timeout of the test script is read, in every shape a repository writes it", () => {
  const root = mkdtempSync(join(tmpdir(), "patrol-suite-"));
  try {
    const write = (test: string) => writeFileSync(join(root, "package.json"), JSON.stringify({ scripts: { test } }));
    write("bun test --timeout 30000 deploy scripts");
    expect(suiteTimeout(root)).toBe("30000");
    write("bun test --timeout=45000");
    expect(suiteTimeout(root)).toBe("45000");
    // A module goes through its own runner first: the flag is still the repository's, wherever it is written.
    write("turbo run test -- --timeout 30000 && bun test --timeout 30000 ./scripts");
    expect(suiteTimeout(root)).toBe("30000");
    write("vitest run");
    expect(suiteTimeout(root)).toBeNull();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
