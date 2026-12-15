import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export interface PluginFixture {
  root: string;
  cleanup: () => void;
}

const MANIFEST = {
  $schema: "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
  name: "fixture-plugin",
  version: "1.0.0",
  description: "A fixture plugin for the loader tests.",
  author: "Patrol Works",
  license: "MIT",
  keywords: ["fixture", "test"],
};

const SKILL = (name: string): string =>
  [
    "---",
    `name: ${name}`,
    "description: Use when the fixture needs this theme.",
    "metadata:",
    "  project: patrol",
    `  theme: ${name}`,
    "  version: 1.0.0",
    "---",
    "",
    `# ${name}`,
    "",
    "Body of the theme.",
    "",
  ].join("\n");

const PERSONA = (name: string, skills: string[]): string =>
  [
    "---",
    `name: ${name}`,
    `description: The ${name} persona of the fixture.`,
    skills.length === 0 ? "skills: []" : "skills:",
    ...skills.map((skill) => `  - ${skill}`),
    "---",
    "",
    `# ${name}`,
    "",
    "Body of the persona.",
    "",
  ].join("\n");

export interface FixtureOptions {
  manifest?: Record<string, unknown>;
  skills?: Record<string, string>;
  personas?: Record<string, string>;
}

/** A minimal valid plugin under `<dir>/fixture-plugin`, with the pieces a test wants to break. */
export function makePlugin(options: FixtureOptions = {}): PluginFixture {
  const directory = mkdtempSync(join(tmpdir(), "patrol-plugins-"));
  const root = join(directory, "fixture-plugin");
  mkdirSync(root);
  writeFileSync(
    join(root, "plugin.json"),
    `${JSON.stringify(options.manifest ?? MANIFEST, null, 2)}\n`,
  );
  const skills = options.skills ?? { analysis: SKILL("analysis") };
  for (const [name, content] of Object.entries(skills)) {
    mkdirSync(join(root, "skills", name), { recursive: true });
    writeFileSync(join(root, "skills", name, "SKILL.md"), content);
  }
  const personas = options.personas ?? { worker: PERSONA("worker", ["analysis"]) };
  for (const [name, content] of Object.entries(personas)) {
    mkdirSync(join(root, "org.patrolworks.patrol", "agents"), { recursive: true });
    writeFileSync(join(root, "org.patrolworks.patrol", "agents", `${name}.md`), content);
  }
  return {
    root,
    cleanup: () => rmSync(directory, { recursive: true, force: true }),
  };
}

export function addSymlink(root: string, relativePath: string, target: string): void {
  const link = join(root, relativePath);
  mkdirSync(join(link, ".."), { recursive: true });
  symlinkSync(target, link);
}

export { MANIFEST, PERSONA, SKILL };
