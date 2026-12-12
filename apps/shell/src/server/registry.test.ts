import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadBackends } from "./registry.ts";

test("loads module descriptors from a directory", async () => {
  const dir = mkdtempSync(join(tmpdir(), "shell-registry-"));
  try {
    writeFileSync(
      join(dir, "sample.ts"),
      `export default {id:'sample', backend:'omnipatrol', prefix:'/api/sample', routes:[{method:'GET', pattern:/^\\/cards$/, role:'viewer', upstream:(path)=>path, credential:'read'}]}`,
    );
    expect((await loadBackends(dir)).map((module) => module.id)).toEqual(["sample"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rejects a descriptor with an invalid role", async () => {
  const dir = mkdtempSync(join(tmpdir(), "shell-registry-"));
  try {
    writeFileSync(
      join(dir, "sample.ts"),
      `export default {id:'sample', backend:'omnipatrol', prefix:'/api/sample', routes:[{method:'GET', pattern:/^\\/cards$/, role:'admin', upstream:(path)=>path, credential:'read'}]}`,
    );
    expect(loadBackends(dir)).rejects.toThrow();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("accepts encodedSlash only as a boolean", async () => {
  const dir = mkdtempSync(join(tmpdir(), "shell-registry-"));
  const body = (flag: string) =>
    `export default {id:'sample', backend:'omnipatrol', prefix:'/api/sample', routes:[{method:'GET', pattern:/^\\/sessions\\/[^/]+$/, role:'viewer', upstream:(path)=>path, credential:'read', encodedSlash:${flag}}]}`;
  try {
    writeFileSync(join(dir, "sample.ts"), body("true"));
    expect((await loadBackends(dir)).map((module) => module.id)).toEqual(["sample"]);
    rmSync(join(dir, "sample.ts"));
    writeFileSync(join(dir, "other.ts"), body("'yes'"));
    await expect(loadBackends(dir)).rejects.toThrow();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
