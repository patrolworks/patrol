import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  MANIFEST_FILE,
  type ModuleManifest,
  parseManifest,
  readManifest,
  readManifests,
} from "../contract/module/manifest.ts";
import { loadModules, matrixProblem } from "./matrix.ts";
import { BASE_MODULES, MODULES, modulesOf, risks } from "./plan.ts";

const contract = join(import.meta.dir, "..", "contract", "module");
const fixture = (name: string): unknown => JSON.parse(readFileSync(join(contract, name), "utf8"));

function withDirectory(files: Record<string, unknown>, use: (directory: string) => void): void {
  const directory = mkdtempSync(join(tmpdir(), "patrol-manifest-"));
  try {
    for (const [name, value] of Object.entries(files)) {
      writeFileSync(join(directory, name), JSON.stringify(value));
    }
    use(directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("what changed in a module decides what needs confirm", () => {
  expect(risks("omnipatrol", ["packages/host/src/cli.ts"], true)).toEqual([]);
  expect(risks("omnipatrol", ["packages/host/src/store/migrations/0002_x.sql"], false)[0]).toContain("migration");
  expect(risks("tracepatrol", ["packages/store-postgres/migrations/0002_x.sql"], false)[0]).toContain("migration");
  expect(risks("omnipatrol", ["deployment/host-image/policy.yaml"], false)[0]).toContain("sandbox");
  expect(risks("omnipatrol", ["agents/developer/profile.yaml"], false)).toEqual([]);
  expect(risks("omnipatrol", ["agents/developer/profile.yaml"], true)[0]).toContain("in progress");
  expect(risks("tracepatrol", ["deployment/nats.conf"], false)).toEqual([]);
  expect(risks("example", ["deployment/host-image/policy.yaml"], false)[0]).toContain("sandbox");
  expect(risks("patrol", ["docs/deploy.md"], false)).toEqual([]);
  expect(risks("patrol", ["deploy/runner.ts"], false)[0]).toContain("deploy service");
});

test("the deploy still sees the same modules, in the same order", () => {
  expect(MODULES).toEqual(["patrol", "tracepatrol", "omnipatrol", "contextpatrol"]);
  expect(BASE_MODULES).toEqual(["patrol"]);
});

test("the shared files and the release matrix are not deployable modules", () => {
  const registry = JSON.parse(readFileSync(join(import.meta.dir, "..", "modules.json"), "utf8")) as Record<
    string,
    { packageName?: string; contracts?: unknown }
  >;
  const modules = Object.entries(registry)
    .filter(([, entry]) => typeof entry.packageName === "string")
    .map(([id]) => id);
  expect(modules.sort()).toEqual([...MODULES].sort());
  for (const key of ["release", "tooling", "manifest", "database", "runtime", "config"])
    expect(MODULES).not.toContain(key);
  const matrix = loadModules(join(import.meta.dir, "..", "modules.json"));
  expect(Object.keys(matrix.release.contracts)).toEqual([
    "shell",
    "module",
    "database",
    "runtime",
    "config",
    "trace",
    "context",
    "correlation",
    "redact",
  ]);
  expect(matrixProblem("patrol", join(import.meta.dir, ".."), matrix)).toBeNull();
  expect(matrixProblem("tooling", join(import.meta.dir, ".."), matrix)).toBeNull();
});

test("the modules come from the registry, base before optional", () => {
  const registry = {
    release: { name: "1.0.0", contracts: {} },
    tooling: { dir: "tooling" },
    manifest: { dir: "contract/module" },
    alpha: { packageName: "alpha", install: "optional" },
    beta: { packageName: "beta", install: "base" },
    gamma: { packageName: "gamma", install: "base" },
  };
  expect(modulesOf(registry)).toEqual({ base: ["beta", "gamma"], all: ["beta", "gamma", "alpha"] });
  expect(() => modulesOf({ beta: { packageName: "beta" } })).toThrow("install");
});

test("the contract's valid manifest is accepted and the invalid one names the field", () => {
  expect(parseManifest(fixture("example.json"))).toEqual(fixture("example.json") as ModuleManifest);
  expect(() => parseManifest(fixture("invalid.example.json"))).toThrow("title");
});

test("a missing field, an unknown field and a wrong type are refused", () => {
  const valid = fixture("example.json") as Record<string, unknown>;
  for (const field of ["id", "title", "version", "health", "services", "secrets", "config", "database"]) {
    const without = { ...valid };
    delete without[field];
    expect(() => parseManifest(without)).toThrow(field);
  }
  expect(() => parseManifest({ ...valid, extra: true })).toThrow("extra");
  expect(() => parseManifest({ ...valid, health: { live: "/health/live" } })).toThrow("health.ready");
  expect(() => parseManifest({ ...valid, version: "1.0" })).toThrow("x.y.z");
  expect(() => parseManifest({ ...valid, health: { live: "health", ready: "/health" } })).toThrow("absolute path");
  expect(() => parseManifest({ ...valid, services: [{ name: "example" }] })).toThrow("services[0].command");
  expect(() => parseManifest({ ...valid, secrets: ["token"] })).toThrow("upper case");
  expect(() => parseManifest({ ...valid, config: "example" })).toThrow("<id>.yaml");
  expect(() => parseManifest([])).toThrow("manifest");
});

test("a module directory is read from its manifest file", () => {
  withDirectory({ [MANIFEST_FILE]: fixture("example.json") }, (directory) => {
    expect(readManifest(directory).id).toBe("example");
  });
  withDirectory({}, (directory) => {
    expect(() => readManifest(directory)).toThrow(`has no ${MANIFEST_FILE}`);
  });
});

test("every module directory is read, and two modules may not declare the same id", () => {
  const example = fixture("example.json") as Record<string, unknown>;
  const first = mkdtempSync(join(tmpdir(), "patrol-manifest-"));
  const second = mkdtempSync(join(tmpdir(), "patrol-manifest-"));
  try {
    writeFileSync(join(first, MANIFEST_FILE), JSON.stringify(example));
    writeFileSync(join(second, MANIFEST_FILE), JSON.stringify({ ...example, id: "another" }));
    expect(readManifests([first, second]).map((manifest) => manifest.id)).toEqual(["example", "another"]);
    writeFileSync(join(second, MANIFEST_FILE), JSON.stringify({ ...example, title: "Another" }));
    expect(() => readManifests([first, second])).toThrow("declared by two manifests");
  } finally {
    rmSync(first, { recursive: true, force: true });
    rmSync(second, { recursive: true, force: true });
  }
});

test("the validator and the contract's schema agree on the fields", () => {
  const schema = fixture("module.schema.json") as { required: string[]; properties: Record<string, unknown> };
  const valid = fixture("example.json") as Record<string, unknown>;
  expect(Object.keys(schema.properties).sort()).toEqual(Object.keys(valid).sort());
  for (const field of schema.required) {
    const { [field]: _removed, ...without } = valid;
    expect(() => parseManifest(without)).toThrow(field);
  }
  expect(() => parseManifest({ ...valid, extra: true })).toThrow("extra");
});

test("the manifest requires a supported database declaration", () => {
  const valid = fixture("example.json") as Record<string, unknown>;
  expect(parseManifest({ ...valid, database: "postgres" }).database).toBe("postgres");
  expect(parseManifest({ ...valid, database: null }).database).toBeNull();
  const { database: _removed, ...missing } = valid;
  expect(() => parseManifest(missing)).toThrow("database");
  expect(() => parseManifest({ ...valid, database: "other" })).toThrow("database");
});

test("lifecycle commands are required and closed, and offers are optional", () => {
  const { offers: _, ...valid } = fixture("example.json") as Record<string, unknown>;
  const lifecycle = { install: "bun install", upgrade: "bun upgrade", rollback: "bun rollback", verify: "bun verify" };
  expect(parseManifest({ ...valid, lifecycle }).lifecycle).toEqual(lifecycle);
  expect(() => parseManifest({ ...valid, lifecycle: { ...lifecycle, install: "" } })).toThrow("lifecycle.install");
  expect(() => parseManifest({ ...valid, lifecycle: { ...lifecycle, unknown: "run" } })).toThrow("unknown");
  expect(() => parseManifest({ ...valid, lifecycle, integrates: ["example"] })).toThrow("integrates");
  expect(() => parseManifest({ ...valid, lifecycle: { ...lifecycle, verify: "run\nmore" } })).toThrow(
    "lifecycle.verify",
  );
});

test("the manifest requires a valid loopback API port", () => {
  const valid = fixture("example.json") as Record<string, unknown>;
  expect(parseManifest({ ...valid, listen: { port: 10234 } }).listen.port).toBe(10234);
  for (const port of [0, 65536, 1.5, "3000"])
    expect(() => parseManifest({ ...valid, listen: { port } })).toThrow("listen.port");
  expect(() => parseManifest({ ...valid, listen: { port: 3000, host: "other" } })).toThrow("host");
});

test("credentials declare shell-presented secrets and lifecycle.purge is optional single-line command", () => {
  const valid = fixture("example.json") as Record<string, unknown>;
  expect(
    parseManifest({
      ...valid,
      credentials: [{ secret: "TOKEN", role: "read" }],
      lifecycle: { ...(valid.lifecycle as Record<string, unknown>), purge: "bun run purge" },
    }),
  ).toMatchObject({
    credentials: [{ secret: "TOKEN", role: "read" }],
    lifecycle: { purge: "bun run purge" },
  });
  const { credentials: _omitted, ...withoutCredentials } = valid;
  expect(parseManifest(withoutCredentials).credentials).toBeUndefined();
  expect(parseManifest({ ...valid, credentials: [] }).credentials).toEqual([]);

  expect(() => parseManifest({ ...valid, credentials: [{ secret: "MISSING_SECRET", role: "read" }] })).toThrow(
    "secrets",
  );
  expect(() =>
    parseManifest({
      ...valid,
      credentials: [
        { secret: "TOKEN", role: "read" },
        { secret: "OPERATOR_TOKEN", role: "read" },
      ],
    }),
  ).toThrow("role");
  expect(() => parseManifest({ ...valid, credentials: [{ secret: "bad_name", role: "read" }] })).toThrow("upper case");
  expect(() => parseManifest({ ...valid, credentials: [{ secret: "TOKEN", role: "admin" }] })).toThrow("role");
  expect(() => parseManifest({ ...valid, credentials: [{ secret: "TOKEN", role: "read", extra: 1 }] })).toThrow(
    "extra",
  );
  expect(() =>
    parseManifest({
      ...valid,
      lifecycle: { ...(valid.lifecycle as Record<string, unknown>), purge: "" },
    }),
  ).toThrow("lifecycle.purge");
  expect(() =>
    parseManifest({
      ...valid,
      lifecycle: { ...(valid.lifecycle as Record<string, unknown>), purge: "one\ntwo" },
    }),
  ).toThrow("lifecycle.purge");
});
