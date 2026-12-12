import { afterAll, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readManifest } from "../manifest.ts";
import { FAKES, type FakeKind, writeFakeModule } from "./index.ts";

const root = mkdtempSync(join(tmpdir(), "patrol-fakes-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const fixture = (name: string) => readFileSync(join(import.meta.dir, "..", "..", "config", "fixtures", name), "utf8");

function run(dir: string, verb: string, input = "") {
  const result = Bun.spawnSync(["bun", "fake.ts", verb], { cwd: dir, stdin: Buffer.from(input) });
  return { code: result.exitCode, out: result.stdout.toString(), err: result.stderr.toString() };
}

test("every fake is a valid manifest and pairs with the others by name", () => {
  const manifests = Object.keys(FAKES).map((kind) =>
    readManifest(writeFakeModule(kind as FakeKind, join(root, `m-${kind}`))),
  );
  expect(manifests.map((m) => m.id)).toEqual(Object.values(FAKES));
  const offered = manifests.flatMap((m) => m.offers ?? []).map((o) => o.name);
  const used = manifests.flatMap((m) => m.uses ?? []).map((u) => u.name);
  expect(used.sort()).toEqual(offered.sort());
});

test("configure is pure and refuses an unknown setting", () => {
  const dir = writeFakeModule("consumer", join(root, "configure"));
  const input = fixture("omnipatrol.input.json");
  const first = run(dir, "configure", input);
  expect(first.code).toBe(0);
  expect(run(dir, "configure", input).out).toBe(first.out);
  const bad = { ...JSON.parse(input), settings: { color: "red" } };
  const refused = run(dir, "configure", JSON.stringify(bad));
  expect(refused.code).toBe(1);
  expect(refused.err.trim()).toBe("modules.omnipatrol.color: unknown key");
});

test("grant prints one new token line per call", () => {
  const dir = writeFakeModule("provider-scoped", join(root, "grant"));
  const input = fixture("grant.input.json");
  const first = run(dir, "grant", input);
  const second = run(dir, "grant", input);
  expect(first.out.split("\n").filter(Boolean)).toHaveLength(1);
  expect(first.out).not.toBe(second.out);
});

test("pending reports a blocking sign-in until setup runs", () => {
  const dir = writeFakeModule("consumer", join(root, "pending"));
  expect(JSON.parse(run(dir, "pending").out).blocking).toBe(true);
  expect(run(dir, "doctor").code).toBe(1);
  expect(run(dir, "setup").code).toBe(0);
  expect(existsSync(join(dir, ".fake-signed-in"))).toBe(true);
  expect(run(dir, "pending").out).toBe("");
  expect(run(dir, "doctor").code).toBe(0);
});
