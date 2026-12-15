import { describe, expect, test } from "bun:test";
import { lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadConfig } from "../../packages/config/src/index.ts";
import {
  digestPersona,
  loadPlugin,
  loadPlugins,
  PluginError,
  personaOf,
  skillsUsed,
  validate,
} from "../../packages/plugins/src/index.ts";
import { addSymlink, MANIFEST, makePlugin, PERSONA, SKILL } from "./fixtures.ts";

const productDir = join(import.meta.dir, "../../plugins");
const productNames = [
  "patrol-analyst",
  "patrol-architect",
  "patrol-architecture-reviewer",
  "patrol-code-reviewer",
  "patrol-developer",
  "patrol-scout",
  "patrol-spec-reviewer",
];
const productRoots = productNames.map((name) => join(productDir, name));

/** Canonical per-persona digests: the persona body and theme bodies are unchanged. */
const expectedDigests: Record<string, string> = {
  analyst: "0cab8cbf17d6bbd142bbf9646f00374aeebf6b625016daaa282cec1c50b4708e",
  architect: "e944abe4a838e3bfba265490f4620f7bff76a8a8ae4829c5b54d40b90c86b874",
  "architecture-reviewer": "93719e6f9c406d2d32b1da3a5009701576ef7a4d087e5191000b4afa011da4c5",
  "code-reviewer": "e0b102fc795630853990f798e1fa42699594e8e9d95c73f22bef607aac1ba19d",
  developer: "1a0b2146b0ca29e633d0db34b75aa9b6fc68af018e74ec57126db6ec57dae464",
  scout: "1b14cc6973e47ae7b4710f3a593eca5c572eebf7af7fbe4d0ad4ecb588a10793",
  "spec-reviewer": "a8aff9f5fc728ccbfb337bbe62492e208d783307afcff2f3e6bcc32f706482be",
};

const expectedSkillsUsed: Record<string, string[]> = {
  analyst: ["patrol-analyst:repository-conventions", "patrol-analyst:specification"],
  architect: [
    "patrol-architect:planning",
    "patrol-architect:repository-conventions",
    "patrol-architect:test-strategy",
  ],
  "architecture-reviewer": [
    "patrol-architecture-reviewer:architecture-review",
    "patrol-architecture-reviewer:repository-conventions",
  ],
  "code-reviewer": ["patrol-code-reviewer:code-review", "patrol-code-reviewer:test-strategy"],
  developer: [
    "patrol-developer:implementation",
    "patrol-developer:repository-conventions",
    "patrol-developer:test-strategy",
  ],
  scout: [
    "patrol-scout:evidence",
    "patrol-scout:improvement-triage",
    "patrol-scout:repository-conventions",
    "patrol-scout:test-strategy",
  ],
  "spec-reviewer": [
    "patrol-spec-reviewer:repository-conventions",
    "patrol-spec-reviewer:spec-review",
  ],
};

function must<T>(value: T | undefined, what: string): T {
  if (value === undefined) throw new Error(`${what} is missing`);
  return value;
}

function themeCopies(): Map<string, string[]> {
  const copies = new Map<string, string[]>();
  for (const root of productRoots) {
    const plugin = loadPlugin(root);
    for (const skill of plugin.skills) {
      const file = join(root, "skills", skill.name, "SKILL.md");
      const body = readFileSync(file, "utf8");
      const known = copies.get(skill.name) ?? [];
      known.push(body);
      copies.set(skill.name, known);
    }
  }
  return copies;
}

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof PluginError ? error.code : "other";
  }
  return "none";
}

describe("agent plugins 1.0 loader", () => {
  test("the seven product plugins load sorted with one persona each", () => {
    const plugins = loadPlugins(productRoots);
    expect(plugins.map((plugin) => plugin.manifest.name)).toEqual(
      [...productNames].sort((left, right) => left.localeCompare(right)),
    );
    for (const plugin of plugins) {
      expect(plugin.manifest.version).toBe("0.2.0");
      expect(plugin.manifest.author).toBe("Patrol Works");
      expect(plugin.manifest.license).toBe("MIT");
      expect(plugin.personas).toHaveLength(1);
    }
    expect(plugins.map((plugin) => plugin.personas[0]?.name).sort()).toEqual([
      "analyst",
      "architect",
      "architecture-reviewer",
      "code-reviewer",
      "developer",
      "scout",
      "spec-reviewer",
    ]);
    const copies = themeCopies();
    expect([...copies.keys()].sort()).toEqual([
      "architecture-review",
      "code-review",
      "evidence",
      "implementation",
      "improvement-triage",
      "planning",
      "repository-conventions",
      "spec-review",
      "specification",
      "test-strategy",
    ]);
    expect([...copies.values()].reduce((sum, bodies) => sum + bodies.length, 0)).toBe(18);
    const developer = plugins.find((plugin) => plugin.manifest.name === "patrol-developer");
    if (developer === undefined) throw new Error("the developer plugin did not load");
    expect(personaOf(developer, "developer").skills).toContain("implementation");
  });

  test("each product persona keeps its canonical digest and theme set", () => {
    const plugins = loadPlugins(productRoots);
    for (const plugin of plugins) {
      const persona = plugin.personas[0];
      if (persona === undefined) throw new Error("a product plugin carries no persona");
      const digest = must(expectedDigests[persona.name], `digest for ${persona.name}`);
      expect(digestPersona(plugin, persona.name)).toBe(digest);
      expect(skillsUsed(plugin, persona.name)).toEqual(
        must(expectedSkillsUsed[persona.name], `skills for ${persona.name}`),
      );
      const report = validate(join(productDir, plugin.manifest.name));
      expect(must(report.digests[persona.name], `report digest for ${persona.name}`)).toBe(digest);
    }
    const scout = plugins.find((plugin) => plugin.manifest.name === "patrol-scout");
    if (scout === undefined) throw new Error("the scout plugin did not load");
    expect(personaOf(scout, "scout").skills).toContain("evidence");
  });

  test("a theme shared between product plugins is byte identical in every copy", () => {
    const copies = themeCopies();
    for (const [theme, bodies] of copies) {
      const first = must(bodies[0], `first copy of ${theme}`);
      for (const body of bodies) {
        expect(body, `theme ${theme} drifts between plugins`).toBe(first);
      }
    }
    expect(must(copies.get("repository-conventions"), "repository-conventions")).toHaveLength(6);
    expect(must(copies.get("test-strategy"), "test-strategy")).toHaveLength(4);
  });

  test("the product plugins carry no README, symlink or escaping path", () => {
    const seen: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name);
        expect(lstatSync(path).isSymbolicLink(), `${path} is a symlink`).toBe(false);
        expect(entry.name === "README.md", `${path} is an internal README`).toBe(false);
        if (entry.isDirectory()) walk(path);
        else seen.push(path);
      }
    };
    for (const root of productRoots) walk(root);
    // 7 manifests + 7 agent files + 18 theme copies; any extra file fails the guard.
    expect(seen).toHaveLength(32);
  });

  test("the digest is deterministic and follows the persona and its skills", () => {
    const root = join(productDir, "patrol-developer");
    const plugin = loadPlugin(root);
    expect(digestPersona(plugin, "developer")).toBe(digestPersona(plugin, "developer"));
    const other = loadPlugin(join(productDir, "patrol-architect"));
    expect(digestPersona(plugin, "developer")).not.toBe(digestPersona(other, "architect"));
    const report = validate(root);
    expect(Object.keys(report.digests)).toEqual(["developer"]);
    // Changing a theme the persona uses changes its digest.
    const skills = new Map(plugin.skills.map((skill) => [skill.name, skill]));
    const used = skills.get("implementation");
    if (used === undefined) throw new Error("the developer plugin is missing implementation");
    used.body = `${used.body}\nedited`;
    expect(digestPersona(plugin, "developer")).not.toBe(report.digests.developer ?? "");
    used.body = used.body.replace("\nedited", "");
    expect(digestPersona(plugin, "developer")).toBe(report.digests.developer ?? "");
  });

  test("every agent ref in the example config and the R1.5 fixture resolves", () => {
    const plugins = loadPlugins(productRoots);
    const byName = new Map(plugins.map((plugin) => [plugin.manifest.name, plugin]));
    const files = [
      join(import.meta.dir, "../../packages/config/patrol.example.yaml"),
      join(import.meta.dir, "../fixtures/r1.5/patrol.yaml"),
    ];
    const resolved: string[] = [];
    for (const file of files) {
      const config = loadConfig(file);
      for (const workflow of Object.values(config.workflows)) {
        for (const [stage, spec] of Object.entries(workflow.stages)) {
          const refs = [
            ...spec.candidates.map((candidate) => candidate.agent),
            spec.reviewer.agent,
            ...(spec.reviewerFallback === null ? [] : [spec.reviewerFallback.agent]),
          ];
          for (const ref of refs) {
            const separator = ref.indexOf(":");
            const plugin = must(
              byName.get(ref.slice(0, separator)),
              `plugin for ${ref} in ${file} ${stage}`,
            );
            // Throws when the persona does not exist in that plugin.
            personaOf(plugin, ref.slice(separator + 1));
            resolved.push(ref);
          }
        }
      }
    }
    // The regression: Plan/Build reviewers are the architecture-reviewer persona in its own
    // plugin — stages the R1.5 vertical never resolves, so only this test catches a bad ref.
    const architectureReviewers = resolved.filter((ref) => ref.endsWith(":architecture-reviewer"));
    expect(architectureReviewers.length).toBeGreaterThan(0);
    expect(new Set(architectureReviewers)).toEqual(
      new Set(["patrol-architecture-reviewer:architecture-reviewer"]),
    );
  });

  test("loadPlugins loads each plugin once and sorts by name", () => {
    expect(loadPlugins([...productRoots].reverse()).map((plugin) => plugin.manifest.name)).toEqual(
      productNames,
    );
    expect(codeOf(() => loadPlugins([productRoots[0] as string, productRoots[0] as string]))).toBe(
      "manifest",
    );
  });
});

describe("validation", () => {
  test("a valid fixture loads", () => {
    const fixture = makePlugin();
    try {
      const plugin = loadPlugin(fixture.root);
      expect(plugin.manifest.name).toBe("fixture-plugin");
      expect(plugin.skills.map((skill) => skill.name)).toEqual(["analysis"]);
      expect(plugin.personas.map((persona) => persona.name)).toEqual(["worker"]);
    } finally {
      fixture.cleanup();
    }
  });

  test("the manifest is closed and exact", () => {
    const cases: Record<string, unknown>[] = [
      { ...MANIFEST, extra: "nope" },
      { ...MANIFEST, $schema: "https://agent-plugins.org/schemas/0.9.0/plugin.schema.json" },
      { ...MANIFEST, name: "Other Name" },
      { ...MANIFEST, version: "1.0" },
      { ...MANIFEST, keywords: [] },
    ];
    for (const manifest of cases) {
      const fixture = makePlugin({ manifest });
      try {
        expect(codeOf(() => loadPlugin(fixture.root))).toBe("manifest");
      } finally {
        fixture.cleanup();
      }
    }
    const wrongName = makePlugin({ manifest: { ...MANIFEST, name: "other-plugin" } });
    try {
      expect(codeOf(() => loadPlugin(wrongName.root))).toBe("manifest");
    } finally {
      wrongName.cleanup();
    }
    const missingKey = { ...MANIFEST } as Record<string, unknown>;
    delete missingKey.license;
    const fixture = makePlugin({ manifest: missingKey });
    try {
      expect(codeOf(() => loadPlugin(fixture.root))).toBe("manifest");
    } finally {
      fixture.cleanup();
    }
  });

  test("a skill must match its directory, say when to use it and carry metadata", () => {
    const broken = [
      SKILL("analysis").replace("name: analysis", "name: other"),
      SKILL("other"),
      SKILL("analysis").replace("Use when the fixture needs this theme.", "A theme."),
      SKILL("analysis").replace(
        "Use when the fixture needs this theme.",
        `Use when ${"x".repeat(1100)}`,
      ),
      SKILL("analysis").replace("  theme: analysis\n", ""),
      SKILL("analysis").replace("  version: 1.0.0\n", ""),
      `${SKILL("analysis").split("---\n\n")[0]}---\n\n`,
    ];
    for (const content of broken) {
      const fixture = makePlugin({ skills: { analysis: content } });
      try {
        expect(codeOf(() => loadPlugin(fixture.root))).toBe("skill");
      } finally {
        fixture.cleanup();
      }
    }
  });

  test("a persona must match its file, reference existing skills and differ from a skill", () => {
    const unclosed = ["---", "name: worker", "description: x", "skills:", "  - analysis", ""].join(
      "\n",
    );
    const cases: Array<{ content: string; code: string }> = [
      { content: unclosed, code: "frontmatter" },
      { content: PERSONA("other", ["analysis"]), code: "agent" },
      { content: PERSONA("worker", ["missing"]), code: "agent" },
      { content: PERSONA("worker", []), code: "agent" },
      { content: `${PERSONA("worker", ["analysis"]).split("---\n\n")[0]}---\n\n`, code: "agent" },
    ];
    for (const testCase of cases) {
      const fixture = makePlugin({ personas: { worker: testCase.content } });
      try {
        expect(codeOf(() => loadPlugin(fixture.root))).toBe(testCase.code);
      } finally {
        fixture.cleanup();
      }
    }
    const asSkillName = makePlugin({
      skills: { analysis: SKILL("analysis"), extra: SKILL("extra") },
      personas: { analysis: PERSONA("analysis", ["extra"]) },
    });
    try {
      expect(codeOf(() => loadPlugin(asSkillName.root))).toBe("agent");
    } finally {
      asSkillName.cleanup();
    }
  });

  test("an orphan theme is refused", () => {
    const fixture = makePlugin({
      skills: { analysis: SKILL("analysis"), orphan: SKILL("orphan") },
      personas: { worker: PERSONA("worker", ["analysis"]) },
    });
    try {
      let message = "";
      try {
        loadPlugin(fixture.root);
      } catch (error) {
        message = error instanceof PluginError ? error.message : "";
      }
      expect(message).toContain("orphan");
      expect(codeOf(() => loadPlugin(fixture.root))).toBe("coverage");
    } finally {
      fixture.cleanup();
    }
  });

  test("symlinks, internal READMEs and escaping paths are refused", () => {
    const linked = makePlugin();
    try {
      addSymlink(linked.root, "skills/analysis/link.md", "/etc/hosts");
      expect(codeOf(() => loadPlugin(linked.root))).toBe("path");
    } finally {
      linked.cleanup();
    }

    const readme = makePlugin();
    try {
      writeFileSync(join(readme.root, "skills", "README.md"), "# readme\n");
      expect(codeOf(() => loadPlugin(readme.root))).toBe("path");
    } finally {
      readme.cleanup();
    }

    // A README at the plugin root is only visible to the tree walk, not to the directory listings.
    const rootReadme = makePlugin();
    try {
      writeFileSync(join(rootReadme.root, "README.md"), "# readme\n");
      expect(codeOf(() => loadPlugin(rootReadme.root))).toBe("path");
    } finally {
      rootReadme.cleanup();
    }

    const escaped = makePlugin();
    try {
      mkdirSync(join(escaped.root, "skills", "escape"), { recursive: true });
      addSymlink(escaped.root, "skills/escape/SKILL.md", "../../../outside.md");
      expect(codeOf(() => loadPlugin(escaped.root))).toBe("path");
    } finally {
      escaped.cleanup();
    }
  });

  test("errors name the plugin, the persona or the skill", () => {
    const fixture = makePlugin({ personas: { worker: PERSONA("worker", ["missing"]) } });
    try {
      let message = "";
      try {
        loadPlugin(fixture.root);
      } catch (error) {
        message = error instanceof PluginError ? error.message : "";
      }
      expect(message).toContain("fixture-plugin");
      expect(message).toContain("worker");
      expect(message).toContain("missing");
    } finally {
      fixture.cleanup();
    }
  });
});
