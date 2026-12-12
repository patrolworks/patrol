import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { lockedSha, releaseLock } from "./release.ts";

test("install requires a valid pinned SHA, except when explicitly using development HEAD", () => {
  const sha = "a".repeat(40);
  const registry = { release: { modules: { patrol: { sha } } } };
  expect(lockedSha(registry, "patrol", false)).toBe(sha);
  expect(() => lockedSha(registry, "example", false)).toThrow("release.modules.example.sha");
  expect(lockedSha(registry, "example", true)).toBeNull();
  expect(() => lockedSha({ release: { modules: { patrol: { sha: "main" } } } }, "patrol", false)).toThrow("sha");
});

test("release-lock updates installed SHAs without losing other registry content", () => {
  const dir = mkdtempSync(join(tmpdir(), "patrol-release-"));
  const path = join(dir, "modules.json");
  writeFileSync(
    path,
    JSON.stringify({ release: { name: "1.0", modules: { other: { sha: "b".repeat(40) } } }, custom: true }),
  );
  releaseLock(path, { patrol: "a".repeat(40) });
  expect(JSON.parse(readFileSync(path, "utf8"))).toEqual({
    release: { name: "1.0", modules: { other: { sha: "b".repeat(40) }, patrol: { sha: "a".repeat(40) } } },
    custom: true,
  });
  expect(() => releaseLock(path, { patrol: "main" })).toThrow("sha");
});
