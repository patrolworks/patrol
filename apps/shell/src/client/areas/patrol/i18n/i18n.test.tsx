import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { BoardPage } from "../components/BoardPage.tsx";
import { CardDetailPage } from "../components/CardDetailPage.tsx";
import { ImprovePage } from "../components/ImprovePage.tsx";
import { LivePage } from "../components/LivePage.tsx";
import { WorkflowsPage } from "../components/WorkflowsPage.tsx";
import { render } from "../test-render.tsx";
import { en } from "./en.ts";
import { ptBR } from "./pt-BR.ts";

const AREA_ROOT = join(import.meta.dir, "..");
const ACCENT = /[áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ]/;

function placeholders(text: string): string[] {
  return [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1] ?? "").sort();
}

test("patrol area dictionaries share identical patrol.* keys, non-empty strings, and placeholders", () => {
  const enKeys = Object.keys(en).sort();
  const ptKeys = Object.keys(ptBR).sort();
  expect(enKeys).toEqual(ptKeys);
  expect(enKeys.length).toBeGreaterThan(150);
  for (const key of enKeys) {
    expect(key.startsWith("patrol.")).toBe(true);
    const enValue = en[key as keyof typeof en];
    const ptValue = ptBR[key as keyof typeof ptBR];
    expect(enValue.trim().length).toBeGreaterThan(0);
    expect(ptValue.trim().length).toBeGreaterThan(0);
    expect(placeholders(ptValue)).toEqual(placeholders(enValue));
  }
});

test("patrol area sources contain no JSX literal display text or hardcoded Portuguese outside i18n", () => {
  for (const path of new Bun.Glob("**/*.{ts,tsx}").scanSync({ cwd: AREA_ROOT, absolute: true })) {
    if (path.endsWith(".test.ts") || path.endsWith(".test.tsx") || path.includes("/i18n/")) continue;
    const source = readFileSync(path, "utf8");
    if (path.endsWith(".tsx")) {
      expect(source.match(/(?<![=])>[ \t]*[A-Za-zÀ-ÿ][^<{}\n]*</g) ?? []).toEqual([]);
    }
    expect(ACCENT.test(source)).toBe(false);
    expect(source).not.toContain('toLocaleTimeString("pt-BR"');
  }
});

test("Board, Card, Live and Improve render localized labels in both en and pt-BR", () => {
  const props = {
    cards: [],
    loading: false,
    error: "",
    updatedAt: 1,
    onRefresh: () => {},
    onOpenLive: () => {},
    onOpenCard: () => {},
  };
  expect(render(<BoardPage {...props} />, { locale: "en" })).toContain("Cards");
  expect(render(<BoardPage {...props} />, { locale: "pt-BR" })).toContain("Cartões");
  expect(render(<LivePage onOpenCard={() => {}} />, { locale: "en" })).toContain("Live executions");
  expect(render(<LivePage onOpenCard={() => {}} />, { locale: "pt-BR" })).toContain("Execuções ao vivo");
  expect(
    render(<ImprovePage initialView={{ repositories: [], runs: [], proposals: [] }} onOpenCard={() => {}} />, {
      locale: "en",
    }),
  ).toContain("No proposals yet.");
  expect(
    render(<ImprovePage initialView={{ repositories: [], runs: [], proposals: [] }} onOpenCard={() => {}} />, {
      locale: "pt-BR",
    }),
  ).toContain("Nenhuma proposta ainda.");
  expect(render(<CardDetailPage cardId="P-1" view={null} error="" onBack={() => {}} />, { locale: "en" })).toContain(
    "Loading details for P-1",
  );
  expect(render(<CardDetailPage cardId="P-1" view={null} error="" onBack={() => {}} />, { locale: "pt-BR" })).toContain(
    "Carregando detalhes de P-1",
  );
  expect(
    render(<WorkflowsPage data={null} loading={false} error="" onSelectWorkflow={() => {}} />, { locale: "en" }),
  ).toContain("No workflows configured.");
  expect(
    render(<WorkflowsPage data={null} loading={false} error="" onSelectWorkflow={() => {}} />, { locale: "pt-BR" }),
  ).toContain("Nenhum workflow configurado.");
});
