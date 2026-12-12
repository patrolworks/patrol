import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { moduleSnapshot, sync } from "./sync-module.ts";

const root = resolve(import.meta.dir, "..");

function bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function text(value: Uint8Array): string {
  return new TextDecoder().decode(value);
}

function sameBytes(left: Uint8Array | undefined, right: Uint8Array): boolean {
  if (!left || left.byteLength !== right.byteLength) return false;
  for (let index = 0; index < left.byteLength; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

function loadTree(directories: string[]): Map<string, Uint8Array> {
  const files = new Map<string, Uint8Array>();
  const visit = (absolute: string, relative: string) => {
    for (const entry of new Bun.Glob("**/*").scanSync({ cwd: absolute, onlyFiles: true, dot: true })) {
      files.set(`${relative}/${entry}`, new Uint8Array(readFileSync(join(absolute, entry))));
    }
  };
  for (const directory of directories) visit(join(root, directory), directory);
  return files;
}

function quiet(run: () => void) {
  const log = console.log;
  console.log = () => {};
  try {
    run();
  } finally {
    console.log = log;
  }
}

function checkoutFor(name: string): string {
  const checkout = realpathSync(mkdtempSync(join(tmpdir(), "patrol-sync-")));
  writeFileSync(join(checkout, "package.json"), JSON.stringify({ name }));
  return checkout;
}

test("test_sync_pins_contract_and_skills_and_reports_drift", () => {
  const source = loadTree([".agents/skills", "contract", "tooling"]);
  source.set("modules.json", new Uint8Array(readFileSync(join(root, "modules.json"))));
  const modules = JSON.parse(text(source.get("modules.json")!)) as Record<
    string,
    {
      packageName: string;
      contract: { document: string; fixtures: string };
    }
  >;

  for (const module of ["omnipatrol", "tracepatrol"] as const) {
    const config = modules[module]!;
    const checkout = checkoutFor(config.packageName);
    try {
      const fixtures = join(checkout, config.contract.fixtures);
      mkdirSync(fixtures, { recursive: true });
      const obsoleteFixture = join(fixtures, "previous.json");
      writeFileSync(obsoleteFixture, "{}");
      const localSkill = join(checkout, ".agents/skills/module-guide/SKILL.md");
      mkdirSync(join(localSkill, ".."), { recursive: true });
      writeFileSync(localSkill, "Module-specific instructions");
      const first = moduleSnapshot(module, checkout, "test-revision", source);
      const lockfile = join(checkout, "patrol.lock.json");

      quiet(() => {
        expect(sync(checkout, first.expected, first.obsolete, true)).toBe(false);
        expect(exists(lockfile)).toBe(false);
        expect(exists(obsoleteFixture)).toBe(true);
        expect(sync(checkout, first.expected, first.obsolete, false)).toBe(true);
        expect(exists(obsoleteFixture)).toBe(false);
        expect(exists(localSkill)).toBe(true);
        const lock = JSON.parse(readFileSync(lockfile, "utf8")) as {
          revision: string;
        };
        expect(lock.revision).toBe("test-revision");
        expect("designVersion" in lock).toBe(false);
        expect(exists(join(checkout, config.contract.document))).toBe(true);
        expect(exists(join(checkout, "apps/web"))).toBe(false);
        expect(exists(join(checkout, "apps/console/src/client/design"))).toBe(false);

        const fixture = join(fixtures, "agent-codex.json");
        const sorted = JSON.stringify(sortKeys(JSON.parse(readFileSync(fixture, "utf8"))));
        writeFileSync(fixture, sorted);
        const second = moduleSnapshot(module, checkout, "test-revision", source);
        expect(sync(checkout, second.expected, second.obsolete, true)).toBe(true);
        expect(readFileSync(fixture, "utf8")).toBe(sorted);

        writeFileSync(fixture, "{}");
        expect(sync(checkout, second.expected, second.obsolete, true)).toBe(false);
      });
    } finally {
      rmSync(checkout, { recursive: true, force: true });
    }
  }
});

test("test_context_contract_has_the_same_source_for_service_and_bridge", () => {
  const source = loadTree(["contract", "tooling"]);
  source.set("modules.json", new Uint8Array(readFileSync(join(root, "modules.json"))));
  source.set("design/version", bytes("1"));
  const modules = JSON.parse(text(source.get("modules.json")!)) as Record<
    string,
    { packageName: string; contextContract: string }
  >;

  for (const module of ["contextpatrol", "omnipatrol"] as const) {
    const config = modules[module]!;
    const checkout = checkoutFor(config.packageName);
    try {
      const { expected } = moduleSnapshot(module, checkout, "test-revision", source);
      const path = config.contextContract;
      for (const file of ["README.md", "protocol.ts", "example.json", "version"]) {
        expect(sameBytes(expected.get(`${path}/${file}`), source.get(`contract/contextpatrol/${file}`)!)).toBe(true);
      }
      const lock = JSON.parse(text(expected.get("patrol.lock.json")!)) as {
        contextContractVersion: string;
        contractVersion?: string;
      };
      expect(lock.contextContractVersion).toBe(text(expected.get(`${path}/version`)!).trim());
      if (module === "omnipatrol") {
        expect(lock.contractVersion).toBe(text(source.get("contract/version")!).trim());
      } else {
        expect(lock.contractVersion).toBeUndefined();
      }
    } finally {
      rmSync(checkout, { recursive: true, force: true });
    }
  }
});

test("test_correlation_is_copied_to_every_module", () => {
  const source = loadTree(["contract", ".agents/skills", "design", "tooling"]);
  source.set("modules.json", new Uint8Array(readFileSync(join(root, "modules.json"))));
  const modules = JSON.parse(text(source.get("modules.json")!)) as Record<
    string,
    { packageName: string; correlation?: string }
  >;
  const contract = new Uint8Array(readFileSync(join(root, "contract/correlation.md")));

  for (const module of ["omnipatrol", "tracepatrol", "contextpatrol"] as const) {
    const config = modules[module]!;
    const checkout = checkoutFor(config.packageName);
    try {
      const { expected, obsolete } = moduleSnapshot(module, checkout, "test-revision", source);
      const relative = config.correlation ?? "docs/correlation.md";
      expect(sameBytes(expected.get(relative), contract)).toBe(true);
      quiet(() => {
        expect(sync(checkout, expected, obsolete, false)).toBe(true);
      });
      expect(sameBytes(new Uint8Array(readFileSync(join(checkout, relative))), contract)).toBe(true);
    } finally {
      rmSync(checkout, { recursive: true, force: true });
    }
  }
});

test("test_module_without_correlation_path_fails", () => {
  const checkout = checkoutFor("patrol");
  try {
    const source = new Map<string, Uint8Array>([
      ["modules.json", bytes(JSON.stringify({ omnipatrol: { packageName: "patrol" } }))],
      ["contract/correlation.md", bytes("version 1\n")],
    ]);
    expect(() => moduleSnapshot("omnipatrol", checkout, "test-revision", source)).toThrow("correlation");
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
});

test("test_wrong_checkout_is_rejected", () => {
  const checkout = checkoutFor("other");
  try {
    writeFileSync(join(checkout, "package.json"), '{"name":"other"}');
    expect(() =>
      moduleSnapshot(
        "omnipatrol",
        checkout,
        "test-revision",
        new Map([["modules.json", bytes('{"omnipatrol":{"packageName":"patrol"}}')]]),
      ),
    ).toThrow("registered for omnipatrol");
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
});

test("the shared tooling is copied into every repo from tooling/", () => {
  const tooling = loadTree(["tooling"]);
  const registry = JSON.parse(readFileSync(join(root, "modules.json"), "utf8")) as {
    tooling: { dir: string; self: { packageName: string }; files: Record<string, string> };
  };
  expect(registry.tooling.dir).toBe("tooling");
  expect(Object.keys(registry.tooling.files).sort()).toEqual([
    ".gitignore",
    "biome.json",
    "ci.yml",
    "tsconfig.base.json",
  ]);
  const source = new Map(tooling);
  source.set(
    "modules.json",
    bytes(
      JSON.stringify({
        tooling: registry.tooling,
        sample: { packageName: "sample", correlation: "docs/correlation.md" },
      }),
    ),
  );
  source.set("contract/correlation.md", bytes("**Version:** 1\n"));

  for (const module of ["sample", "tooling"] as const) {
    const checkout = checkoutFor(module === "tooling" ? registry.tooling.self.packageName : "sample");
    try {
      const { expected, obsolete } = moduleSnapshot(module, checkout, "test-revision", source);
      for (const [name, destination] of Object.entries(registry.tooling.files)) {
        expect(sameBytes(expected.get(destination), tooling.get(`tooling/${name}`)!)).toBe(true);
      }
      expect(expected.has("patrol.lock.json")).toBe(module === "sample");
      if (module === "tooling") {
        // The repository that owns the shared files receives the copies, and nothing else.
        expect([...expected.keys()].sort()).toEqual(Object.values(registry.tooling.files).sort());
      }
      quiet(() => {
        expect(sync(checkout, expected, obsolete, false)).toBe(true);
      });
      expect(readFileSync(join(checkout, ".github/workflows/ci.yml"), "utf8")).toBe(
        text(tooling.get("tooling/ci.yml")!),
      );
      const again = moduleSnapshot(module, checkout, "test-revision", source);
      quiet(() => {
        expect(sync(checkout, again.expected, again.obsolete, true)).toBe(true);
      });
      writeFileSync(join(checkout, "biome.json"), "{}");
      const drifted = moduleSnapshot(module, checkout, "test-revision", source);
      quiet(() => {
        expect(sync(checkout, drifted.expected, drifted.obsolete, true)).toBe(false);
      });
    } finally {
      rmSync(checkout, { recursive: true, force: true });
    }
  }

  const checkout = checkoutFor("patrol");
  try {
    expect(() => moduleSnapshot("sample", checkout, "test-revision", source)).toThrow(
      "does not match the package registered for sample",
    );
    expect(() => moduleSnapshot("unknown", checkout, "test-revision", source)).toThrow("unknown module 'unknown'");
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }

  const other = checkoutFor("other");
  try {
    expect(() => moduleSnapshot("tooling", other, "test-revision", source)).toThrow(
      "is not the repository that owns tooling",
    );
  } finally {
    rmSync(other, { recursive: true, force: true });
  }
});

test("the manifest contract is copied into every module, and not into the repository that owns it", () => {
  const source = loadTree(["contract", "tooling"]);
  const registry = JSON.parse(readFileSync(join(root, "modules.json"), "utf8")) as {
    tooling: unknown;
    manifest: { dir: string; destination: string };
  };
  source.set(
    "modules.json",
    bytes(
      JSON.stringify({
        tooling: registry.tooling,
        manifest: registry.manifest,
        sample: { packageName: "sample", correlation: "docs/correlation.md" },
      }),
    ),
  );
  source.set("contract/correlation.md", bytes("**Version:** 1\n"));
  const checkout = checkoutFor("sample");
  try {
    const { expected } = moduleSnapshot("sample", checkout, "test-revision", source);
    for (const file of [
      "README.md",
      "example.json",
      "invalid.example.json",
      "module.schema.json",
      "manifest.ts",
      "version",
    ]) {
      expect(
        sameBytes(
          expected.get(`${registry.manifest.destination}/${file}`),
          source.get(`${registry.manifest.dir}/${file}`)!,
        ),
      ).toBe(true);
    }
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
  const own = checkoutFor("patrol");
  try {
    const { expected } = moduleSnapshot("tooling", own, "test-revision", source);
    expect([...expected.keys()].some((path) => path.startsWith(`${registry.manifest.destination}/`))).toBe(false);
  } finally {
    rmSync(own, { recursive: true, force: true });
  }
});

test("json with reordered keys is equivalent and not rewritten", () => {
  const checkout = checkoutFor("tracepatrol");
  try {
    const source = sourceForContract({
      "contract/fixtures/sample.json": bytes('{\n  "a": 2,\n  "b": 1\n}\n'),
    });
    const first = moduleSnapshot("tracepatrol", checkout, "test-revision", source);
    quiet(() => {
      expect(sync(checkout, first.expected, first.obsolete, false)).toBe(true);
    });
    const fixture = join(checkout, "contract/fixtures/sample.json");
    writeFileSync(fixture, '{"b":1,"a":2}');
    const second = moduleSnapshot("tracepatrol", checkout, "test-revision", source);
    quiet(() => {
      expect(sync(checkout, second.expected, second.obsolete, true)).toBe(true);
    });
    expect(readFileSync(fixture, "utf8")).toBe('{"b":1,"a":2}');
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
});

test("a symlink inside the checkout is an unsafe snapshot path", () => {
  const checkout = checkoutFor("patrol");
  try {
    mkdirSync(join(checkout, "docs"), { recursive: true });
    symlinkSync(join(checkout, "package.json"), join(checkout, "docs/correlation.md"));
    const source = new Map<string, Uint8Array>([
      [
        "modules.json",
        bytes(JSON.stringify({ omnipatrol: { packageName: "patrol", correlation: "docs/correlation.md" } })),
      ],
      ["contract/correlation.md", bytes("same\n")],
    ]);
    const { expected, obsolete } = moduleSnapshot("omnipatrol", checkout, "test-revision", source);
    expect(() => sync(checkout, expected, obsolete, false)).toThrow(/unsafe snapshot path/);

    const escaped = new Map<string, Uint8Array>([["../outside.txt", bytes("no\n")]]);
    expect(() => sync(checkout, escaped, new Set(), false)).toThrow(/unsafe snapshot path/);
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
});

test("files are copied byte for byte", () => {
  const crlf = new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x31, 0x7d, 0x0d, 0x0a]);
  const binary = new Uint8Array([0x00, 0xff, 0x0d, 0x0a, 0xfe]);
  const checkout = checkoutFor("omnipatrol");
  try {
    const source = sourceForContract({
      "contract/fixtures/crlf.json": crlf,
      "contract/correlation.md": binary,
    });
    const { expected, obsolete } = moduleSnapshot("omnipatrol", checkout, "test-revision", source);
    quiet(() => {
      expect(sync(checkout, expected, obsolete, false)).toBe(true);
    });
    expect(sameBytes(new Uint8Array(readFileSync(join(checkout, "packages/testing/contract/crlf.json"))), crlf)).toBe(
      true,
    );
    expect(sameBytes(new Uint8Array(readFileSync(join(checkout, "docs/correlation.md"))), binary)).toBe(true);
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
});

test("--check prints outdated and obsolete paths sorted and exits 1", () => {
  const checkout = checkoutFor("omnipatrol");
  try {
    mkdirSync(join(checkout, ".agents/skills/patrol-extra"), { recursive: true });
    writeFileSync(join(checkout, ".agents/skills/patrol-extra/SKILL.md"), "local");
    const result = Bun.spawnSync({
      cmd: ["bun", join(root, "scripts/sync-module.ts"), "omnipatrol", checkout, "--check"],
      cwd: root,
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(result.exitCode).toBe(1);
    const lines = result.stdout
      .toString()
      .trim()
      .split("\n")
      .filter((line) => line !== "");
    const outdated = lines.filter((line) => line.startsWith("outdated ")).map((line) => line.slice("outdated ".length));
    const obsolete = lines.filter((line) => line.startsWith("obsolete ")).map((line) => line.slice("obsolete ".length));
    expect(outdated.length).toBeGreaterThan(0);
    expect(obsolete).toContain(".agents/skills/patrol-extra/SKILL.md");
    expect(lines).toEqual([
      ...sortedPaths(outdated).map((path) => `outdated ${path}`),
      ...sortedPaths(obsolete).map((path) => `obsolete ${path}`),
    ]);
    expect(result.stdout.toString()).not.toContain(": patrol ");
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
});

function exists(path: string): boolean {
  try {
    return readFileSync(path).byteLength >= 0;
  } catch {
    return false;
  }
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value !== null && typeof value === "object") {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = sortKeys((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

function sortedPaths(paths: string[]): string[] {
  return [...paths].sort((left, right) => {
    const a = left.split("/");
    const b = right.split("/");
    const length = Math.min(a.length, b.length);
    for (let index = 0; index < length; index += 1) {
      if (a[index]! < b[index]!) return -1;
      if (a[index]! > b[index]!) return 1;
    }
    return a.length - b.length;
  });
}

function sourceForContract(extra: Record<string, Uint8Array>): Map<string, Uint8Array> {
  const modules = JSON.parse(readFileSync(join(root, "modules.json"), "utf8")) as {
    omnipatrol: unknown;
    tracepatrol: unknown;
  };
  const source = new Map<string, Uint8Array>([
    ["modules.json", bytes(JSON.stringify({ omnipatrol: modules.omnipatrol, tracepatrol: modules.tracepatrol }))],
    ["contract/README.md", bytes("# contract\n")],
    ["contract/version", bytes("1\n")],
    ["contract/correlation.md", bytes("correlation\n")],
    ["contract/contextpatrol/version", bytes("1\n")],
    ["contract/redact/version", bytes("1\n")],
    ["design/version", bytes("1\n")],
  ]);
  for (const [path, value] of Object.entries(extra)) source.set(path, value);
  return source;
}

test("the redaction policy is the same file in every repository, and a divergent copy is reported", () => {
  const source = loadTree(["contract", "tooling"]);
  source.set("modules.json", new Uint8Array(readFileSync(join(root, "modules.json"))));
  const registry = JSON.parse(text(source.get("modules.json")!)) as Record<
    string,
    { packageName?: string; redactContract?: string }
  >;
  const files = ["redact.ts", "redact.test.ts", "version"];
  const copies: string[] = [];
  for (const module of ["tracepatrol", "contextpatrol", "omnipatrol"] as const) {
    const config = registry[module]!;
    expect([module, config.redactContract]).toEqual([module, "contract/redact"]);
    const checkout = checkoutFor(config.packageName ?? "");
    try {
      const first = moduleSnapshot(module, checkout, "test-revision", source);
      for (const file of files) {
        expect(sameBytes(first.expected.get(`contract/redact/${file}`), source.get(`contract/redact/${file}`)!)).toBe(
          true,
        );
      }
      copies.push(text(first.expected.get("contract/redact/redact.ts")!));
      const lock = JSON.parse(text(first.expected.get("patrol.lock.json")!)) as { redactContractVersion: string };
      expect(lock.redactContractVersion).toBe(text(source.get("contract/redact/version")!).trim());
      quiet(() => expect(sync(checkout, first.expected, first.obsolete, false)).toBe(true));

      // A copy that drifted is what `--check` exists for: it names the path and fails.
      writeFileSync(join(checkout, "contract/redact/redact.ts"), 'export const REDACTED = "[masked]";\n');
      const second = moduleSnapshot(module, checkout, "test-revision", source);
      const printed: string[] = [];
      const log = console.log;
      console.log = (line: string) => printed.push(line);
      try {
        expect(sync(checkout, second.expected, second.obsolete, true)).toBe(false);
      } finally {
        console.log = log;
      }
      expect(printed).toEqual(["outdated contract/redact/redact.ts"]);
    } finally {
      rmSync(checkout, { recursive: true, force: true });
    }
  }
  // One file, three copies: the policy cannot differ between modules by accident.
  expect(copies.length).toBe(3);
  expect(new Set(copies).size).toBe(1);
});

test("the runtime contract is copied to every module", () => {
  const source = loadTree(["contract", "tooling"]);
  const registry = JSON.parse(readFileSync(join(root, "modules.json"), "utf8"));
  source.set(
    "modules.json",
    bytes(
      JSON.stringify({
        tooling: registry.tooling,
        runtime: registry.runtime,
        sample: { packageName: "sample", correlation: "docs/correlation.md" },
      }),
    ),
  );
  source.set("contract/correlation.md", bytes("**Version:** 1\n"));
  const checkout = checkoutFor("sample");
  try {
    const { expected } = moduleSnapshot("sample", checkout, "revision", source);
    expect(sameBytes(expected.get("contract/runtime/version"), source.get("contract/runtime/version")!)).toBe(true);
    expect(sameBytes(expected.get("contract/runtime/apple.ts"), source.get("contract/runtime/apple.ts")!)).toBe(true);
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
});

test("the database contract is copied to every module", () => {
  const source = loadTree(["contract", "tooling"]);
  const registry = JSON.parse(readFileSync(join(root, "modules.json"), "utf8"));
  source.set(
    "modules.json",
    bytes(
      JSON.stringify({
        tooling: registry.tooling,
        database: registry.database,
        sample: { packageName: "sample", correlation: "docs/correlation.md" },
      }),
    ),
  );
  source.set("contract/correlation.md", bytes("**Version:** 1\n"));
  const checkout = checkoutFor("sample");
  try {
    const { expected } = moduleSnapshot("sample", checkout, "revision", source);
    expect(sameBytes(expected.get("contract/database/migrate.ts"), source.get("contract/database/migrate.ts")!)).toBe(
      true,
    );
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
});
