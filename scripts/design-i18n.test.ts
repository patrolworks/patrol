import { expect, test } from "bun:test";
import { formatters, LOCALE_KEY, readSavedLocale, resolveLocale, saveLocale, translate } from "../design/i18n.ts";

test("pt-PT and pt fall back to pt-BR, es falls back to en", () => {
  expect(resolveLocale(null, ["pt-PT"])).toBe("pt-BR");
  expect(resolveLocale(null, ["pt"])).toBe("pt-BR");
  expect(resolveLocale(null, ["es-ES", "es"])).toBe("en");
  expect(resolveLocale(null, ["fr"])).toBe("en");
  expect(resolveLocale(null, ["pt-BR"])).toBe("pt-BR");
});

test("a saved locale wins over the browser", () => {
  expect(resolveLocale("en", ["pt-BR"])).toBe("en");
  expect(resolveLocale("pt-BR", ["en-US"])).toBe("pt-BR");
});

test("an invalid saved locale is ignored", () => {
  expect(resolveLocale("pt-PT", ["en-US"])).toBe("en");
  expect(resolveLocale("xx", ["pt-PT"])).toBe("pt-BR");
});

test("blocked localStorage neither throws nor breaks the choice", () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    get() {
      throw new Error("blocked");
    },
  });
  try {
    expect(readSavedLocale()).toBeNull();
    expect(() => saveLocale("pt-BR")).not.toThrow();
    expect(resolveLocale(readSavedLocale(), ["pt"])).toBe("pt-BR");
  } finally {
    if (original) Object.defineProperty(globalThis, "localStorage", original);
  }
});

test("plural forms in en and pt-BR, zero uses other unless zero is given", () => {
  const card = { one: "{count} card", other: "{count} cards" };
  expect(translate("en", card, { count: 1 })).toBe("1 card");
  expect(translate("en", card, { count: 2 })).toBe("2 cards");
  expect(translate("en", card, { count: 0 })).toBe("0 cards");
  expect(translate("en", { ...card, zero: "no cards" }, { count: 0 })).toBe("no cards");
  const cartao = { one: "{count} cartão", other: "{count} cartões" };
  expect(translate("pt-BR", cartao, { count: 1 })).toBe("1 cartão");
  expect(translate("pt-BR", cartao, { count: 2 })).toBe("2 cartões");
  expect(translate("pt-BR", cartao, { count: 0 })).toBe("0 cartões");
});

test("missing params leave the placeholder visible", () => {
  expect(translate("en", "{name}", {})).toBe("{name}");
  expect(translate("en", { other: "{name} and {count}" }, { count: 2 })).toBe("{name} and 2");
});

test("usd formats by locale with the same value", () => {
  expect(formatters("en").usd(1.5)).toBe("$1.50");
  expect(formatters("pt-BR").usd(1.5)).toBe("US$ 1,50");
  expect(formatters("en").number(1234.5, 1)).toBe("1,234.5");
  expect(formatters("pt-BR").number(1234.5, 1)).toBe("1.234,5");
  expect(LOCALE_KEY).toBe("patrol-locale");
});
