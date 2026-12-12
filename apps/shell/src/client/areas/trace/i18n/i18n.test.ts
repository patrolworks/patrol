import { expect, test } from "bun:test";
import { en } from "./en";
import { apiError, type T } from "./index";
import { ptBR } from "./pt-BR";

test("trace messages are namespaced and translated in both locales", () => {
  expect(Object.keys(en).every((key) => key.startsWith("trace."))).toBe(true);
  expect(Object.keys(ptBR).sort()).toEqual(Object.keys(en).sort());
});

const t = ((key: keyof typeof en) => ptBR[key]) as T;

test("pt-BR has every key of en", () => {
  expect(Object.keys(ptBR).sort()).toEqual(Object.keys(en).sort());
});

test("unknown api error code shows the original message", () => {
  expect(apiError({ code: "teapot", message: "I am a teapot" }, t)).toBe("I am a teapot");
  expect(apiError({ message: "plain" }, t)).toBe("plain");
});

test("known api error code is translated", () => {
  expect(apiError({ code: "unauthorized", message: "Unauthorized" }, t)).toBe(ptBR["trace.errors.unauthorized"]);
  expect(apiError({ code: "unauthorized", message: "Unauthorized" }, t)).not.toBe("Unauthorized");
});
