/**
 * One word per thing: an agent, a run and a repository. The identifiers and the routes may use whatever they need; what a
 * person reads may not call the same thing by five names.
 */
import { expect, test } from "bun:test";
import { en as contextEn } from "./areas/context/i18n/en.ts";
import { ptBR as contextPt } from "./areas/context/i18n/pt-BR.ts";
import { en as patrolEn } from "./areas/patrol/i18n/en.ts";
import { ptBR as patrolPt } from "./areas/patrol/i18n/pt-BR.ts";
import { en as traceEn } from "./areas/trace/i18n/en.ts";
import { ptBR as tracePt } from "./areas/trace/i18n/pt-BR.ts";
import { messages } from "./i18n.ts";

const dictionaries: [string, Record<string, string>][] = [
  ["trace en", traceEn as Record<string, string>],
  ["trace pt-BR", tracePt as Record<string, string>],
  ["cards en", patrolEn as Record<string, string>],
  ["cards pt-BR", patrolPt as Record<string, string>],
  ["context en", contextEn as Record<string, string>],
  ["context pt-BR", contextPt as Record<string, string>],
  ...Object.entries(messages).map(([locale, dict]): [string, Record<string, string>] => [
    `shell ${locale}`,
    dict as Record<string, string>,
  ]),
];

test("no visible text calls an agent a harness, a run a session, or a repository a scope", () => {
  const found: string[] = [];
  for (const [where, dict] of dictionaries)
    for (const [key, value] of Object.entries(dict))
      if (typeof value === "string" && /\b(harness|scope|session)s?\b/i.test(value))
        found.push(`${where} ${key}: ${value}`);
  expect(found).toEqual([]);
});

test("titles are sentence case and carry no ampersand", () => {
  const found: string[] = [];
  for (const [where, dict] of dictionaries)
    for (const [key, value] of Object.entries(dict)) {
      if (!/\.(title|heading|nav\.|nav$)/.test(key) || typeof value !== "string") continue;
      // A word with a capital in the middle, outside the first, is Title Case.
      // A leading arrow or punctuation is not a word of the title.
      const words = value
        .replace(/^[^\p{L}\p{N}]+/u, "")
        .split(/\s+/)
        .slice(1)
        .filter((word) => /^[A-Z][a-z]/.test(word));
      if (words.length > 0 || value.includes("&")) found.push(`${where} ${key}: ${value}`);
    }
  expect(found).toEqual([]);
});

test("the section titles of the trace are sentence case too", async () => {
  const { en } = await import("./areas/trace/i18n/en.ts");
  const found: string[] = [];
  for (const [key, value] of Object.entries(en as Record<string, string>)) {
    // The titles of a panel or a page, not the labels of a control.
    if (!/\.(title|bottlenecks|where|matrix|evolution|paretoTitle)$/.test(key) || typeof value !== "string") continue;
    const words = value
      .replace(/^[^\p{L}\p{N}]+/u, "")
      .split(/\s+/)
      .slice(1)
      .filter((w) => /^[A-Z][a-z]/.test(w));
    if (words.length > 0 || value.includes("&")) found.push(`${key}: ${value}`);
  }
  expect(found).toEqual([]);
});
