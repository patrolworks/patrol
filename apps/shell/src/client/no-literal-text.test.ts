import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { messages } from "./i18n.ts";

test("client JSX has no literal display text and locales have the same keys", () => {
  for (const path of new Bun.Glob("**/*.tsx").scanSync({ cwd: import.meta.dir, absolute: true })) {
    if (path.endsWith(".test.tsx")) continue;
    const source = readFileSync(path, "utf8");
    expect(source.match(/(?<![=])>[ \t]*[A-Za-zÀ-ÿ][^<{}\n]*</g) ?? []).toEqual([]);
  }
  expect(Object.keys(messages.en).sort()).toEqual(Object.keys(messages["pt-BR"]).sort());
});
