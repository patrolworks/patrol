import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  digestPersona,
  listSkills,
  loadPlugin,
  loadPlugins,
  PluginError,
  personaOf,
  skillsUsed,
  validate,
} from "../../packages/plugins/src/index.ts";
import { addSymlink, MANIFEST, makePlugin, PERSONA, SKILL } from "./fixtures.ts";

const productRoot = join(import.meta.dir, "../../plugins/patrol-workflow");

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof PluginError ? error.code : "other";
  }
  return "none";
}

describe("agent plugins 1.0 loader", () => {
  test("the product plugin loads with seven personas and ten themes", () => {
    const plugin = loadPlugin(productRoot);
    expect(plugin.manifest.name).toBe("patrol-workflow");
    expect(plugin.manifest.version).toBe("1.0.0");
    expect(plugin.manifest.author).toBe("Patrol Works");
    expect(plugin.manifest.license).toBe("MIT");
    expect(plugin.personas.map((persona) => persona.name).sort()).toEqual([
      "analyst",
      "architect",
      "architecture-reviewer",
      "code-reviewer",
      "developer",
      "scout",
      "spec-reviewer",
    ]);
    expect(listSkills(plugin)).toEqual([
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
    expect(skillsUsed(plugin, "developer")).toEqual([
      "patrol-workflow:implementation",
      "patrol-workflow:repository-conventions",
      "patrol-workflow:test-strategy",
    ]);
    expect(personaOf(plugin, "scout").skills).toContain("evidence");
  });

  test("the digest is deterministic and follows the persona and its skills", () => {
    const plugin = loadPlugin(productRoot);
    expect(digestPersona(plugin, "developer")).toBe(digestPersona(plugin, "developer"));
    expect(digestPersona(plugin, "developer")).not.toBe(digestPersona(plugin, "architect"));
    const report = validate(productRoot);
    expect(Object.keys(report.digests).sort()).toEqual(report.personas);
    // Changing a theme the persona uses changes its digest; an unrelated theme does not.
    const skills = new Map(plugin.skills.map((skill) => [skill.name, skill]));
    const used = skills.get("implementation");
    const unused = skills.get("evidence");
    if (used === undefined || unused === undefined) throw new Error("fixture is missing a skill");
    used.body = `${used.body}\nedited`;
    const baseline = report.digests.developer ?? "";
    const afterUsed = digestPersona(plugin, "developer");
    expect(afterUsed).not.toBe(baseline);
    used.body = used.body.replace("\nedited", "");
    unused.body = `${unused.body}\nedited`;
    expect(digestPersona(plugin, "developer")).toBe(baseline);
  });

  test("loadPlugins loads each plugin once and sorts by name", () => {
    expect(loadPlugins([productRoot]).map((plugin) => plugin.manifest.name)).toEqual([
      "patrol-workflow",
    ]);
    expect(codeOf(() => loadPlugins([productRoot, productRoot]))).toBe("manifest");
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
