import { describe, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

/**
 * Documentation layout of this repository: the root carries the two short entry points, the long-form documents
 * live in `docs/`, and every relative document link points at a file that exists.
 */
const repoRoot = resolve(import.meta.dir, "..");
const ROOT_DOCS = ["AGENTS.md", "README.md"];
const DOCS_DIRECTORY = "docs";
const DOC_MOVED_FROM_ROOT = ["ARCHITECTURE.md", "SECURITY.md"];
const DOCS_LONG_FORM = ["ARCHITECTURE.md", "PLUGINS.md", "SECURITY.md"];

function rootMarkdownFiles(): string[] {
  return readdirSync(repoRoot, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".md"))
    .map((entry) => entry.name)
    .sort();
}

function markdownFilesIn(directory: string): string[] {
  const absolute = join(repoRoot, directory);
  if (!existsSync(absolute) || !statSync(absolute).isDirectory()) return [];
  return readdirSync(absolute, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".md"))
    .map((entry) => join(directory, entry.name))
    .sort();
}

interface DocumentLink {
  source: string;
  target: string;
}

/** Relative markdown links only: absolute URLs, anchors and empty targets are not repository paths. */
function relativeLinks(source: string): DocumentLink[] {
  const text = readFileSync(join(repoRoot, source), "utf8");
  const links: DocumentLink[] = [];
  for (const match of text.matchAll(/\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
    const raw = match[1] as string;
    if (raw.startsWith("http://") || raw.startsWith("https://") || raw.startsWith("mailto:"))
      continue;
    if (raw.startsWith("#") || raw.length === 0) continue;
    if (isAbsolute(raw)) {
      links.push({ source, target: raw });
      continue;
    }
    const withoutAnchor = raw.split("#")[0] as string;
    if (withoutAnchor.length === 0) continue;
    links.push({ source, target: withoutAnchor });
  }
  return links;
}

function resolvedTarget(link: DocumentLink): string {
  return resolve(repoRoot, dirname(link.source), link.target);
}

describe("documentation layout", () => {
  test("the repository root keeps only README.md and AGENTS.md as documentation", () => {
    expect(rootMarkdownFiles()).toEqual(ROOT_DOCS);
  });

  test("the long-form documents live in docs/", () => {
    for (const name of DOC_MOVED_FROM_ROOT) {
      expect(existsSync(join(repoRoot, DOCS_DIRECTORY, name))).toBe(true);
      expect(existsSync(join(repoRoot, name))).toBe(false);
    }
    expect(markdownFilesIn(DOCS_DIRECTORY)).toEqual(
      DOCS_LONG_FORM.map((name) => join(DOCS_DIRECTORY, name)).sort(),
    );
  });

  test("every relative link in the root documents resolves", () => {
    const links = ROOT_DOCS.flatMap((source) => relativeLinks(source));
    expect(links.length).toBeGreaterThan(0);
    for (const link of links) {
      const target = resolvedTarget(link);
      expect(isAbsolute(link.target)).toBe(false);
      expect(existsSync(target)).toBe(true);
      expect(relative(repoRoot, target).startsWith("..")).toBe(false);
    }
  });

  test("the root documents link to the documents that live in docs/", () => {
    const targets = ROOT_DOCS.flatMap((source) => relativeLinks(source)).map((link) =>
      relative(repoRoot, resolvedTarget(link)),
    );
    for (const name of DOCS_LONG_FORM) {
      expect(targets).toContain(join(DOCS_DIRECTORY, name));
    }
  });

  test("every relative link inside docs/ resolves", () => {
    for (const source of markdownFilesIn(DOCS_DIRECTORY)) {
      for (const link of relativeLinks(source)) {
        expect(isAbsolute(link.target)).toBe(false);
        expect(existsSync(resolvedTarget(link))).toBe(true);
      }
    }
  });
});
