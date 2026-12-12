import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { validateSkills } from "./validate-skills.ts";

const root = resolve(import.meta.dir, "..");

test("name different from the directory is rejected", () => {
  const directory = tempSkills();
  try {
    writeSkill(directory, "alpha", "beta", "Use when testing.", "Body.\n");
    const result = run(directory);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("alpha: name 'beta' must match the directory");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("an invalid name is rejected", () => {
  const directory = tempSkills();
  try {
    writeSkill(directory, "Bad", "Bad", "Use when testing.", "Body.\n");
    const result = run(directory);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("Bad: name allows only a-z, 0-9 and hyphen");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("an empty description is rejected", () => {
  const directory = tempSkills();
  try {
    writeFileSync(skillFile(directory, "alpha"), "---\nname: alpha\ndescription:\n---\nBody.\n");
    const result = run(directory);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("alpha: description is empty");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("a description longer than 1024 characters is rejected", () => {
  const directory = tempSkills();
  try {
    const description = `use when ${"x".repeat(1016)}`;
    expect(description.length).toBe(1025);
    writeSkill(directory, "alpha", "alpha", description, "Body.\n");
    const result = run(directory);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("alpha: description is 1025 characters");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('a description without "use when" is rejected', () => {
  const directory = tempSkills();
  try {
    writeSkill(directory, "alpha", "alpha", "helps with databases", "Body.\n");
    const result = run(directory);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("alpha: description must say when to use the skill");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("a skill longer than 500 lines is rejected", () => {
  const directory = tempSkills();
  try {
    const text = `---\nname: alpha\ndescription: Use when testing.\n---\n${"line\n".repeat(500)}`;
    writeFileSync(skillFile(directory, "alpha"), text);
    const lineCount = text.split("\n").length - 1 + (text.endsWith("\n") ? 0 : 1);
    const result = run(directory);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain(`alpha: SKILL.md is ${lineCount} lines`);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("an empty body is rejected", () => {
  const directory = tempSkills();
  try {
    writeFileSync(skillFile(directory, "alpha"), "---\nname: alpha\ndescription: Use when testing.\n---\n");
    const result = run(directory);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("alpha: body is empty");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("a nested references file is rejected", () => {
  const directory = tempSkills();
  try {
    writeSkill(directory, "alpha", "alpha", "Use when testing.", "Body.\n");
    const nested = join(directory, "alpha/references/nested");
    mkdirSync(nested, { recursive: true });
    writeFileSync(join(nested, "file.md"), "note\n");
    const result = run(directory);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("alpha: references/nested/file.md is nested deeper than references/");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("an unlinked references file is rejected", () => {
  const directory = tempSkills();
  try {
    writeSkill(directory, "alpha", "alpha", "Use when testing.", "Body.\n");
    const references = join(directory, "alpha/references");
    mkdirSync(references, { recursive: true });
    writeFileSync(join(references, "note.md"), "note\n");
    const result = run(directory);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("alpha: references/note.md is not linked from SKILL.md");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("the skills in this repository are valid", () => {
  const count = readdirSync(join(root, ".agents/skills")).filter((name) =>
    statSync(join(root, ".agents/skills", name)).isDirectory(),
  ).length;
  const result = Bun.spawnSync({
    cmd: ["bun", join(root, "scripts/validate-skills.ts")],
    cwd: root,
    stdout: "pipe",
    stderr: "pipe",
  });
  expect(result.exitCode).toBe(0);
  expect(result.stdout.toString()).toBe(`skills: ${count} valid\n`);
  expect(result.stderr.toString()).toBe("");
});

function tempSkills(): string {
  return mkdtempSync(join(tmpdir(), "patrol-skills-"));
}

function skillFile(directory: string, name: string): string {
  const skill = join(directory, name);
  mkdirSync(skill, { recursive: true });
  return join(skill, "SKILL.md");
}

function writeSkill(directory: string, folder: string, name: string, description: string, body: string): void {
  writeFileSync(skillFile(directory, folder), `---\nname: ${name}\ndescription: ${description}\n---\n${body}`);
}

function run(directory: string): { code: number; stderr: string; stdout: string } {
  let stderr = "";
  let stdout = "";
  const error = console.error;
  const log = console.log;
  console.error = (message?: unknown) => {
    stderr += `${message}\n`;
  };
  console.log = (message?: unknown) => {
    stdout += `${message}\n`;
  };
  try {
    return { code: validateSkills(directory), stderr, stdout };
  } finally {
    console.error = error;
    console.log = log;
  }
}
