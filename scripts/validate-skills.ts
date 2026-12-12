import { readdirSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";

export const MAX_DESCRIPTION = 1024;
export const MAX_SKILL_LINES = 500;

const SKILLS = resolve(import.meta.dir, "../.agents/skills");

class SkillViolation extends Error {}

export function validateSkills(skillsDir: string): number {
  try {
    checkSkills(skillsDir);
    return 0;
  } catch (error) {
    if (error instanceof SkillViolation) return 1;
    throw error;
  }
}

function checkSkills(skillsDir: string): void {
  if (!isDirectory(skillsDir)) fail(`missing ${skillsDir}`);
  let found = 0;
  for (const skillDir of skillDirectories(skillsDir)) {
    const skillMd = `${skillDir}/${"SKILL.md"}`;
    const name = skillDir.slice(skillsDir.replace(/\/+$/, "").length + 1);
    if (!isFile(skillMd)) fail(`${name}: missing SKILL.md`);
    found += 1;
    const text = new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(skillMd));
    const { data, body } = parseFrontmatter(text, skillMd);
    const skillName = data.name ?? "";
    const description = data.description ?? "";
    if (skillName !== name) fail(`${name}: name ${quoted(skillName)} must match the directory`);
    const problem = validName(skillName);
    if (problem) fail(`${name}: ${problem}`);
    if (!description) fail(`${skillName}: description is empty`);
    if (description.length > MAX_DESCRIPTION) {
      fail(`${skillName}: description is ${description.length} characters`);
    }
    if (!description.toLowerCase().includes("use when")) {
      fail(`${skillName}: description must say when to use the skill`);
    }
    const lineCount = text.split("\n").length - 1 + (text.endsWith("\n") ? 0 : 1);
    if (lineCount > MAX_SKILL_LINES) fail(`${skillName}: SKILL.md is ${lineCount} lines`);
    if (body.trim() === "") fail(`${skillName}: body is empty`);
    const references = `${skillDir}/references`;
    if (isDirectory(references)) {
      for (const relative of referenceFiles(skillDir)) {
        if ((relative.match(/\//g) ?? []).length !== 1) {
          fail(`${skillName}: ${relative} is nested deeper than references/`);
        }
        const file = relative.slice(relative.lastIndexOf("/") + 1);
        if (!text.includes(`references/${file}`) && !text.includes(relative)) {
          fail(`${skillName}: ${relative} is not linked from SKILL.md`);
        }
      }
    }
  }
  if (found === 0) fail("no skills found");
  console.log(`skills: ${found} valid`);
}

function parseFrontmatter(text: string, path: string): { data: Record<string, string>; body: string } {
  if (!text.startsWith("---\n")) fail(`${path}: must start with a --- frontmatter fence`);
  const end = text.indexOf("\n---\n", 4);
  if (end === -1) fail(`${path}: frontmatter is not closed with ---`);
  const raw = text.slice(4, end);
  const body = text.slice(end + 5);
  const data: Record<string, string> = {};
  const lines = raw.split("\n");
  let index = 0;
  while (index < lines.length) {
    const line = lines[index] ?? "";
    if (line.trim() === "") {
      index += 1;
      continue;
    }
    if (line.startsWith(" ") || line.startsWith("\t")) {
      fail(`${path}: unexpected indent outside a block: ${quoted(line)}`);
    }
    if (!line.includes(":")) fail(`${path}: not a key: ${quoted(line)}`);
    const colon = line.indexOf(":");
    const key = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();
    if (value === ">" || value === ">-" || value === "|" || value === "|-") {
      index += 1;
      const folded: string[] = [];
      while (index < lines.length && indented(lines[index] ?? "")) {
        folded.push((lines[index] ?? "").trim());
        index += 1;
      }
      data[key] = folded.filter((part) => part !== "").join(" ");
      continue;
    }
    if (value === "") {
      index += 1;
      const block: string[] = [];
      while (index < lines.length && indented(lines[index] ?? "")) {
        block.push((lines[index] ?? "").trim());
        index += 1;
      }
      data[key] = block.join("\n");
      continue;
    }
    data[key] = stripEnds(stripEnds(value.trim(), '"'), "'");
    index += 1;
  }
  return { data, body };
}

function validName(name: string): string | undefined {
  if (name.length < 1 || name.length > 64) return "name length must be 1-64";
  if (name.startsWith("-") || name.endsWith("-")) return "name must not start or end with a hyphen";
  if (name.includes("--")) return "name must not contain consecutive hyphens";
  for (const char of name) {
    if (!(isLowerLetter(char) || isAsciiDigit(char) || char === "-")) {
      return "name allows only a-z, 0-9 and hyphen";
    }
  }
  return undefined;
}

function skillDirectories(skillsDir: string): string[] {
  return readdirSync(skillsDir)
    .filter((name) => isDirectory(`${skillsDir}/${name}`))
    .sort(comparePath)
    .map((name) => `${skillsDir}/${name}`);
}

function referenceFiles(skillDir: string): string[] {
  const found: string[] = [];
  const walk = (absolute: string) => {
    for (const entry of readdirSync(absolute, { withFileTypes: true })) {
      const path = `${absolute}/${entry.name}`;
      if (entry.isSymbolicLink()) {
        if (!isDirectory(path)) found.push(relativePosix(skillDir, path));
        continue;
      }
      if (entry.isDirectory()) {
        walk(path);
        continue;
      }
      found.push(relativePosix(skillDir, path));
    }
  };
  walk(`${skillDir}/references`);
  return found.sort(comparePath);
}

function fail(message: string): never {
  console.error(`skills: ${message}`);
  throw new SkillViolation(message);
}

function indented(line: string): boolean {
  return line.startsWith(" ") || line.startsWith("\t");
}

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

function isLowerLetter(char: string): boolean {
  return char.toLowerCase() === char && char.toUpperCase() !== char;
}

function isAsciiDigit(char: string): boolean {
  return char >= "0" && char <= "9";
}

function stripEnds(value: string, chars: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && chars.includes(value[start] ?? "")) start += 1;
  while (end > start && chars.includes(value[end - 1] ?? "")) end -= 1;
  return value.slice(start, end);
}

function relativePosix(base: string, target: string): string {
  const prefix = base.endsWith("/") ? base : `${base}/`;
  return target.startsWith(prefix) ? target.slice(prefix.length) : target;
}

function comparePath(left: string, right: string): number {
  const a = left.split("/");
  const b = right.split("/");
  const length = Math.min(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    if ((a[index] ?? "") < (b[index] ?? "")) return -1;
    if ((a[index] ?? "") > (b[index] ?? "")) return 1;
  }
  return a.length - b.length;
}

function quoted(value: string): string {
  const quote = value.includes("'") && !value.includes('"') ? '"' : "'";
  let out = "";
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (char === "\\") out += "\\\\";
    else if (char === "\n") out += "\\n";
    else if (char === "\r") out += "\\r";
    else if (char === "\t") out += "\\t";
    else if (char === quote) out += `\\${quote}`;
    else if (code < 32 || code === 127) out += `\\x${code.toString(16).padStart(2, "0")}`;
    else out += char;
  }
  return `${quote}${out}${quote}`;
}

if (import.meta.main) process.exit(validateSkills(SKILLS));
