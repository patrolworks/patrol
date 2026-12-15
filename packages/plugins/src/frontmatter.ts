import { PluginError } from "./errors.ts";

export interface Frontmatter {
  data: Record<string, unknown>;
  body: string;
}

const DELIMITER = "---";

/**
 * A document starts with a `---` line, a YAML mapping, a closing `---` line, and a body. The YAML is parsed by
 * Bun's parser and then narrowed strictly: only mappings of scalars, scalar lists and string maps are accepted, so
 * a document cannot smuggle structure the plugin format does not define.
 */
export function parseFrontmatter(text: string, where: string): Frontmatter {
  const lines = text.split("\n");
  if (lines[0]?.trim() !== DELIMITER) {
    throw new PluginError("frontmatter", `${where}: the document does not start with frontmatter`);
  }
  const end = lines.findIndex((line, index) => index > 0 && line.trim() === DELIMITER);
  if (end === -1) {
    throw new PluginError("frontmatter", `${where}: the frontmatter is not closed`);
  }
  const raw = lines.slice(1, end).join("\n");
  let parsed: unknown;
  try {
    parsed = Bun.YAML.parse(raw);
  } catch {
    throw new PluginError("frontmatter", `${where}: the frontmatter is not valid YAML`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new PluginError("frontmatter", `${where}: the frontmatter must be a mapping`);
  }
  const data = parsed as Record<string, unknown>;
  for (const [key, value] of Object.entries(data)) {
    if (!isScalarOrList(value)) {
      throw new PluginError("frontmatter", `${where}: the ${key} field has an unsupported shape`);
    }
  }
  return {
    data,
    body: lines
      .slice(end + 1)
      .join("\n")
      .trim(),
  };
}

function isScalarOrList(value: unknown): boolean {
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean")
    return true;
  if (Array.isArray(value)) {
    return value.every((entry) => typeof entry === "string" || typeof entry === "number");
  }
  if (typeof value === "object" && value !== null) {
    return Object.values(value).every(
      (entry) => typeof entry === "string" || typeof entry === "number",
    );
  }
  return false;
}
