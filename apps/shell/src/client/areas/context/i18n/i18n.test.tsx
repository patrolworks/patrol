import { expect, test } from "bun:test";
import { en } from "./en.ts";
import { I18nProvider, useT } from "./index.tsx";
import { ptBR } from "./pt-BR.ts";

test("context messages are namespaced and translated in both locales", () => {
  expect(Object.keys(en).every((key) => key.startsWith("context."))).toBe(true);
  expect(Object.keys(ptBR).sort()).toEqual(Object.keys(en).sort());
  for (const [key, value] of Object.entries(en)) {
    expect([key, value.length > 0]).toEqual([key, true]);
    expect([key, ptBR[key as keyof typeof en].length > 0]).toEqual([key, true]);
  }
});

test("every api error code the service can return has a message", () => {
  const keys = Object.keys(en).filter((key) => key.startsWith("context.errors."));
  expect(keys.sort()).toEqual([
    "context.errors.analysis_failed",
    "context.errors.document_not_found",
    "context.errors.document_too_large",
    "context.errors.repository_not_found",
    "context.errors.service_busy",
    "context.errors.snapshot_not_found",
  ]);
});

function Probe() {
  const { t, locale } = useT();
  return (
    <span>
      {locale}:{t("context.snapshots.heading", { repo: "example/project" })}
    </span>
  );
}

test("the provider translates the route parameters", async () => {
  const { renderToStaticMarkup } = await import("react-dom/server");
  expect(
    renderToStaticMarkup(
      <I18nProvider locale="pt-BR">
        <Probe />
      </I18nProvider>,
    ),
  ).toContain("pt-BR:Snapshots de example/project");
});
