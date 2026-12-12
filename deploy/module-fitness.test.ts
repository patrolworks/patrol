import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** What the deploy may not know: the modules are whatever the registry names, and their manifest describes them. */
const ids = /omnipatrol|tracepatrol|contextpatrol/i;

test("no deploy code or script names a module of the family", () => {
  const files = [...new Bun.Glob("**/*.{ts,sh}").scanSync({ cwd: import.meta.dir })].filter(
    (file) => !file.endsWith(".test.ts") && !file.includes("node_modules/"),
  );
  // Enough files to know the glob reached the subdirectories as well.
  expect(files).toContain("platform/manager.ts");
  expect(files).toContain("deploy.sh");
  const found = files.filter((file) => ids.test(readFileSync(join(import.meta.dir, file), "utf8")));
  expect(found).toEqual([]);
});
