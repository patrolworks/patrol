import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");

/** What one page has to hold: the prose of the guide, besides the real output it quotes. */
const ONE_PAGE = 60;

/** The non-empty lines outside every fenced block. */
function proseLines(text: string): string[] {
  let fenced = false;
  return text.split("\n").filter((line) => {
    if (line.startsWith("```")) {
      fenced = !fenced;
      return false;
    }
    return !fenced && line.trim() !== "";
  });
}

function usageVerbs(path: string, prefix: string): Set<string> {
  const source = readFileSync(join(root, path), "utf8");
  const match = /const USAGE\s*=\s*"([^"]+)"/.exec(source);
  if (!match?.[1]) throw new Error(`USAGE constant missing in ${path}`);
  const verbs = new Set<string>();
  const body = match[1].replace(/^usage:\s*/, "");
  for (const part of body.split("|")) {
    const tokens = part.trim().split(/\s+/);
    const start = tokens[0] === prefix ? 1 : 0;
    const verb = tokens[start];
    if (verb && /^[a-z][a-z-]*$/.test(verb)) verbs.add(verb);
  }
  return verbs;
}

const docsDir = join(root, "docs");
const docFiles = () =>
  readdirSync(docsDir)
    .filter((name) => name.endsWith(".md"))
    .sort();
const read = (path: string): string => readFileSync(join(root, path), "utf8");

/** Every `deploy.sh <verb> [<subcommand>]` the docs cite, with the file that cites it. */
function citedCommands(): { verb: string; subcommand: string; file: string }[] {
  const found: { verb: string; subcommand: string; file: string }[] = [];
  for (const file of docFiles()) {
    for (const match of read(join("docs", file)).matchAll(/\bdeploy\.sh\s+([^\s`'")|,;]+)(?:\s+([^\s`'")|,;]+))?/g)) {
      const verb = match[1] ?? "";
      if (verb.startsWith("<")) continue;
      found.push({ verb, subcommand: match[2] ?? "", file });
    }
  }
  return found;
}

test("every deploy.sh command cited in docs/*.md matches USAGE in deploy/main.ts and deploy/db.ts", () => {
  const mainVerbs = usageVerbs("deploy/main.ts", "deploy.sh");
  const dbVerbs = usageVerbs("deploy/db.ts", "db");
  expect(docFiles().length).toBeGreaterThan(0);

  const violations: string[] = [];
  const cited = citedCommands();
  for (const { verb, subcommand, file } of cited) {
    if (!mainVerbs.has(verb)) {
      violations.push(`${file}: unknown verb 'deploy.sh ${verb}'`);
      continue;
    }
    if (verb === "db" && subcommand && !subcommand.startsWith("<") && !subcommand.startsWith("-")) {
      if (!dbVerbs.has(subcommand)) violations.push(`${file}: unknown subcommand 'deploy.sh db ${subcommand}'`);
    }
  }

  expect(cited.length).toBeGreaterThan(0);
  expect(violations).toEqual([]);
});

test("every deploy.sh command of USAGE is cited in docs/*.md", () => {
  const cited = new Set(citedCommands().map((command) => command.verb));
  const undocumented = [...usageVerbs("deploy/main.ts", "deploy.sh")].filter((verb) => !cited.has(verb)).sort();
  expect(undocumented).toEqual([]);
});

test("the install guide is one page and covers the whole install", () => {
  const guide = read("docs/install.md");
  expect(proseLines(guide).length).toBeLessThanOrEqual(ONE_PAGE);
  for (const wanted of [
    "## Requirements",
    "patrol.yaml",
    "deploy.sh setup",
    "deploy.sh setup --check",
    "deploy.sh doctor",
  ])
    expect([wanted, guide.includes(wanted)]).toEqual([wanted, true]);
  // The guide sends the rest to the documents that own it instead of carrying a second copy.
  expect(guide).toContain("deploy.md");
  expect(guide).not.toContain("deploy.yaml");
});

test("the patrol.yaml of the guide is the example of the contract, byte for byte", () => {
  const blocks = [...read("docs/install.md").matchAll(/```yaml\n([\s\S]*?)```/g)].map((match) => match[1] ?? "");
  // One example in the guide, and it is the file the contract's own tests parse: there is no second shape to drift.
  expect(blocks).toEqual([read("contract/config/example.yaml")]);
});
