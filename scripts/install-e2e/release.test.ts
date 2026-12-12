import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveRelease } from "./release.ts";
import { fakeExec } from "./testing.ts";

test("the CI lock resolves missing revisions and overrides one module without leaking the token", async () => {
  const root = mkdtempSync(join(tmpdir(), "patrol-e2e-release-"));
  const ids = ["patrol", "omnipatrol", "tracepatrol", "contextpatrol"];
  const doc = {
    release: { name: "1", modules: { contextpatrol: { sha: "c".repeat(40) } } },
    ...Object.fromEntries(ids.map((id) => [id, { repository: `https://forge.invalid/${id}` }])),
  };
  writeFileSync(join(root, "modules.json"), JSON.stringify(doc));
  const exec = fakeExec({
    "git ls-remote https://forge.invalid/omnipatrol main": { out: `${"a".repeat(40)}\trefs/heads/main\n` },
  });
  const lines: string[] = [];
  const result = await resolveRelease({
    root,
    exec,
    patrol: "1".repeat(40),
    overrides: { tracepatrol: "b".repeat(40) },
    token: "sentinel-not-real",
    log: (line) => lines.push(line),
  });
  expect(result).toEqual({
    patrol: "1".repeat(40),
    omnipatrol: "a".repeat(40),
    tracepatrol: "b".repeat(40),
    contextpatrol: "c".repeat(40),
  });
  expect(JSON.parse(readFileSync(join(root, "modules.json"), "utf8")).release.modules.tracepatrol.sha).toBe(
    "b".repeat(40),
  );
  expect(lines.join("\n")).toContain("tracepatrol");
  expect(lines.join("\n") + JSON.stringify(exec.calls)).not.toContain("sentinel-not-real");
});
