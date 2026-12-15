import { createHash } from "node:crypto";
import { readdirSync } from "node:fs";
import { PluginError } from "./errors.ts";
import { assertPluginTree, listDirectory, readPluginFile, resolveInside } from "./files.ts";
import { parseFrontmatter } from "./frontmatter.ts";

/** The one manifest schema version this loader understands. */
export const MANIFEST_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json";
/** Client extension namespace for Patrol personas, until the format defines agents itself. */
export const AGENTS_NAMESPACE = "org.patrolworks.patrol";
export const MANIFEST_FILE = "plugin.json";
export const SKILLS_DIRECTORY = "skills";
export const AGENTS_DIRECTORY = `${AGENTS_NAMESPACE}/agents`;
export const SKILL_FILE = "SKILL.md";
export const MAX_DESCRIPTION = 1024;

const NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/;
const VERSION_PATTERN = /^\d+\.\d+\.\d+$/;
const MANIFEST_KEYS = [
  "$schema",
  "name",
  "version",
  "description",
  "author",
  "license",
  "keywords",
] as const;

export interface PluginManifest {
  schema: string;
  name: string;
  version: string;
  description: string;
  author: string;
  license: string;
  keywords: string[];
}

export interface Skill {
  name: string;
  description: string;
  metadata: Record<string, string>;
  body: string;
  path: string;
}

export interface Persona {
  name: string;
  description: string;
  skills: string[];
  harness: string | null;
  model: string | null;
  effort: string | null;
  body: string;
  path: string;
}

export interface Plugin {
  root: string;
  manifest: PluginManifest;
  skills: Skill[];
  personas: Persona[];
}

function requireString(
  data: Record<string, unknown>,
  key: string,
  where: string,
  code: "manifest" | "skill" | "agent" | "frontmatter",
): string {
  const value = data[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new PluginError(code, `${where}: ${key} must be a non-empty string`);
  }
  return value.trim();
}

function requireName(value: string, where: string, code: "manifest" | "skill" | "agent"): string {
  if (!NAME_PATTERN.test(value)) {
    throw new PluginError(code, `${where}: name must match ${NAME_PATTERN.source}`);
  }
  return value;
}

function parseManifest(root: string): PluginManifest {
  const text = readPluginFile(root, MANIFEST_FILE, MANIFEST_FILE);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new PluginError("manifest", `${MANIFEST_FILE}: the manifest is not valid JSON`);
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new PluginError("manifest", `${MANIFEST_FILE}: the manifest must be an object`);
  }
  const data = raw as Record<string, unknown>;
  for (const key of Object.keys(data)) {
    if (!(MANIFEST_KEYS as readonly string[]).includes(key)) {
      throw new PluginError("manifest", `${MANIFEST_FILE}: unknown key ${key}`);
    }
  }
  for (const key of MANIFEST_KEYS) {
    if (!(key in data)) {
      throw new PluginError("manifest", `${MANIFEST_FILE}: missing key ${key}`);
    }
  }
  const schema = requireString(data, "$schema", MANIFEST_FILE, "manifest");
  if (schema !== MANIFEST_SCHEMA) {
    throw new PluginError("manifest", `${MANIFEST_FILE}: $schema must be ${MANIFEST_SCHEMA}`);
  }
  const name = requireName(
    requireString(data, "name", MANIFEST_FILE, "manifest"),
    MANIFEST_FILE,
    "manifest",
  );
  const version = requireString(data, "version", MANIFEST_FILE, "manifest");
  if (!VERSION_PATTERN.test(version)) {
    throw new PluginError("manifest", `${MANIFEST_FILE}: version must look like 1.0.0`);
  }
  const description = requireString(data, "description", MANIFEST_FILE, "manifest");
  if (description.length > MAX_DESCRIPTION) {
    throw new PluginError(
      "manifest",
      `${MANIFEST_FILE}: description is longer than ${MAX_DESCRIPTION}`,
    );
  }
  const author = requireString(data, "author", MANIFEST_FILE, "manifest");
  const license = requireString(data, "license", MANIFEST_FILE, "manifest");
  const keywords = data.keywords;
  if (!Array.isArray(keywords) || keywords.length === 0) {
    throw new PluginError("manifest", `${MANIFEST_FILE}: keywords must be a non-empty list`);
  }
  for (const keyword of keywords) {
    if (typeof keyword !== "string" || !NAME_PATTERN.test(keyword)) {
      throw new PluginError("manifest", `${MANIFEST_FILE}: keywords must be short lowercase names`);
    }
  }
  return { schema, name, version, description, author, license, keywords: keywords as string[] };
}

function parseSkill(root: string, name: string, pluginName: string): Skill {
  const path = `${SKILLS_DIRECTORY}/${name}/${SKILL_FILE}`;
  const where = `${pluginName}/${name}`;
  resolveInside(root, path, where);
  const { data, body } = parseFrontmatter(readPluginFile(root, path, where), where);
  const declared = requireString(data, "name", where, "skill");
  if (declared !== name) {
    throw new PluginError("skill", `${where}: name must equal the directory name`);
  }
  const description = requireString(data, "description", where, "skill");
  if (description.length > MAX_DESCRIPTION) {
    throw new PluginError("skill", `${where}: description is longer than ${MAX_DESCRIPTION}`);
  }
  if (!/^use when\b/i.test(description)) {
    throw new PluginError("skill", `${where}: description must say when to use the skill`);
  }
  const metadata = data.metadata;
  if (typeof metadata !== "object" || metadata === null || Array.isArray(metadata)) {
    throw new PluginError("skill", `${where}: metadata must be a map of strings`);
  }
  const metadataEntries: Record<string, string> = {};
  for (const [key, value] of Object.entries(metadata as Record<string, unknown>)) {
    if (typeof value !== "string" || value.length === 0) {
      throw new PluginError("skill", `${where}: metadata.${key} must be a non-empty string`);
    }
    metadataEntries[key] = value;
  }
  for (const required of ["project", "theme", "version"]) {
    if (!(required in metadataEntries)) {
      throw new PluginError("skill", `${where}: metadata.${required} is required`);
    }
  }
  if (metadataEntries.theme !== name) {
    throw new PluginError("skill", `${where}: metadata.theme must equal the skill name`);
  }
  if (body.length === 0) {
    throw new PluginError("skill", `${where}: the skill body is empty`);
  }
  return { name, description, metadata: metadataEntries, body, path };
}

function optionalString(data: Record<string, unknown>, key: string, where: string): string | null {
  const value = data[key];
  if (value === undefined) return null;
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new PluginError("agent", `${where}: ${key} must be a non-empty string when present`);
  }
  return value.trim();
}

function parsePersona(
  root: string,
  file: string,
  pluginName: string,
  skills: Set<string>,
): Persona {
  const name = file.endsWith(".md") ? file.slice(0, -3) : file;
  const path = `${AGENTS_DIRECTORY}/${file}`;
  const where = `${pluginName}/${name}`;
  if (!file.endsWith(".md")) {
    throw new PluginError("agent", `${where}: an agent must be a markdown file`);
  }
  if (!NAME_PATTERN.test(name)) {
    throw new PluginError("agent", `${where}: name must match ${NAME_PATTERN.source}`);
  }
  if (skills.has(name)) {
    throw new PluginError("agent", `${where}: a persona cannot reuse a skill name`);
  }
  const { data, body } = parseFrontmatter(readPluginFile(root, path, where), where);
  const declared = requireString(data, "name", where, "agent");
  if (declared !== name) {
    throw new PluginError("agent", `${where}: name must equal the file name`);
  }
  const description = requireString(data, "description", where, "agent");
  if (description.length > MAX_DESCRIPTION) {
    throw new PluginError("agent", `${where}: description is longer than ${MAX_DESCRIPTION}`);
  }
  const declaredSkills = data.skills;
  if (!Array.isArray(declaredSkills) || declaredSkills.length === 0) {
    throw new PluginError("agent", `${where}: skills must name at least one skill`);
  }
  const referenced: string[] = [];
  for (const entry of declaredSkills) {
    if (typeof entry !== "string") {
      throw new PluginError("agent", `${where}: skills must be names`);
    }
    if (!skills.has(entry)) {
      throw new PluginError("agent", `${where}: skill ${entry} does not exist in this plugin`);
    }
    if (!referenced.includes(entry)) referenced.push(entry);
  }
  if (body.length === 0) {
    throw new PluginError("agent", `${where}: the persona body is empty`);
  }
  return {
    name,
    description,
    skills: referenced.sort(),
    harness: optionalString(data, "harness", where),
    model: optionalString(data, "model", where),
    effort: optionalString(data, "effort", where),
    body,
    path,
  };
}

function requireDirectory(root: string, directory: string, pluginName: string): void {
  try {
    listDirectory(root, directory, `${pluginName}/${directory}`);
  } catch (error) {
    if (error instanceof PluginError && error.code === "path") {
      throw new PluginError(
        "path",
        `${pluginName}: ${directory} must be a directory inside the plugin`,
      );
    }
    throw error;
  }
}

/** Load and validate one plugin: manifest, skills, personas, coverage. Every error names what failed. */
export function loadPlugin(root: string): Plugin {
  const manifest = parseManifest(root);
  assertPluginTree(root, manifest.name);
  if (
    manifest.name !==
    root
      .replace(/[\\/]+$/, "")
      .split(/[\\/]/)
      .pop()
  ) {
    throw new PluginError(
      "manifest",
      `${manifest.name}: the plugin name must equal its directory name`,
    );
  }
  requireDirectory(root, SKILLS_DIRECTORY, manifest.name);
  requireDirectory(root, AGENTS_DIRECTORY, manifest.name);

  const skills: Skill[] = listDirectory(root, SKILLS_DIRECTORY, manifest.name).map((name) =>
    parseSkill(root, name, manifest.name),
  );
  if (skills.length === 0) {
    throw new PluginError("skill", `${manifest.name}: the plugin has no skills`);
  }
  const skillNames = new Set(skills.map((skill) => skill.name));

  const files = listAgentFiles(root, manifest.name);
  const personas = files.map((file) => parsePersona(root, file, manifest.name, skillNames));
  if (personas.length === 0) {
    throw new PluginError("agent", `${manifest.name}: the plugin has no personas`);
  }
  const personaNames = new Set(personas.map((persona) => persona.name));
  if (personaNames.size !== personas.length) {
    throw new PluginError("agent", `${manifest.name}: two personas share a name`);
  }
  const used = new Set(personas.flatMap((persona) => persona.skills));
  const orphans = [...skillNames].filter((name) => !used.has(name)).sort();
  if (orphans.length > 0) {
    throw new PluginError(
      "coverage",
      `${manifest.name}: skills not referenced by any persona: ${orphans.join(", ")}`,
    );
  }
  return { root, manifest, skills: skills.sort((a, b) => a.name.localeCompare(b.name)), personas };
}

/** Agent files under the agents directory: `.md` files only, sorted, and nothing else. */
function listAgentFiles(root: string, pluginName: string): string[] {
  const directory = resolveInside(root, AGENTS_DIRECTORY, pluginName);
  const entries = readdirSync(directory, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      throw new PluginError("path", `${pluginName}: symlinks are not allowed inside a plugin`);
    }
    if (!entry.isFile() || !entry.name.endsWith(".md")) {
      throw new PluginError(
        "agent",
        `${pluginName}: ${AGENTS_DIRECTORY}/${entry.name} is not an agent file`,
      );
    }
    files.push(entry.name);
  }
  if (files.length === 0) {
    throw new PluginError("agent", `${pluginName}: the plugin has no personas`);
  }
  return files.sort();
}

export function loadPlugins(roots: readonly string[]): Plugin[] {
  const plugins = roots.map(loadPlugin);
  const names = new Set<string>();
  for (const plugin of plugins) {
    if (names.has(plugin.manifest.name)) {
      throw new PluginError("manifest", `${plugin.manifest.name}: the plugin is loaded twice`);
    }
    names.add(plugin.manifest.name);
  }
  return plugins.sort((a, b) => a.manifest.name.localeCompare(b.manifest.name));
}

export function listSkills(plugin: Plugin): string[] {
  return plugin.skills.map((skill) => skill.name);
}

export function personaOf(plugin: Plugin, name: string): Persona {
  const persona = plugin.personas.find((entry) => entry.name === name);
  if (persona === undefined) {
    throw new PluginError("agent", `${plugin.manifest.name}: persona ${name} does not exist`);
  }
  return persona;
}

/** `plugin:skill` names, sorted, as a receipt records them. */
export function skillsUsed(plugin: Plugin, name: string): string[] {
  const persona = personaOf(plugin, name);
  return persona.skills.map((skill) => `${plugin.manifest.name}:${skill}`);
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/** Deterministic per persona: the body, the skills and their bodies, and the pinned harness settings. */
export function digestPersona(plugin: Plugin, name: string): string {
  const persona = personaOf(plugin, name);
  const skills = persona.skills.map((skillName) => {
    const skill = plugin.skills.find((entry) => entry.name === skillName);
    if (skill === undefined) {
      throw new PluginError("digest", `${plugin.manifest.name}: skill ${skillName} is missing`);
    }
    return `${skill.name}\n${skill.description}\n${sha256(skill.body)}`;
  });
  const canonical = [
    `persona/${persona.name}`,
    `description/${persona.description}`,
    `harness/${persona.harness ?? "-"}`,
    `model/${persona.model ?? "-"}`,
    `effort/${persona.effort ?? "-"}`,
    `body/${sha256(persona.body)}`,
    ...skills,
  ].join("\n");
  return sha256(canonical);
}

export interface ValidationReport {
  plugin: string;
  version: string;
  personas: string[];
  skills: string[];
  digests: Record<string, string>;
}

/** The whole plugin, validated, with one digest per persona and its sorted skills. */
export function validate(root: string): ValidationReport {
  const plugin = loadPlugin(root);
  const digests: Record<string, string> = {};
  for (const persona of plugin.personas)
    digests[persona.name] = digestPersona(plugin, persona.name);
  return {
    plugin: plugin.manifest.name,
    version: plugin.manifest.version,
    personas: plugin.personas.map((persona) => persona.name).sort(),
    skills: listSkills(plugin),
    digests,
  };
}
