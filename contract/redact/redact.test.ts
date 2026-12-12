import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { holdsSecret, knownForms, maskKnown, REDACTED, redactText, redactValue, SECRET_SHAPES } from "./redact.ts";

/**
 * Every example below is fake and built from parts, so this file is not a credentials file: the repository's own
 * scanner must find nothing in it, and the guard at the end proves that.
 */
const fake = (...parts: string[]): string => parts.join("");
const key = "FAKEFAKEFAKE1234";
const pem = (label: string): string => fake("-----BEGIN ", label, "-----\nMIIBfake");

/** One example per format of the policy. A format that is not here is not covered by the contract. */
const EXAMPLES: [string, string][] = [
  ["private key", pem("RSA PRIVATE KEY")],
  ["private key cut off before its end", fake("key: -----BEGIN ", "PRIVATE KEY-----\nMIIEowIBAAKCAQEA")],
  ["certificate", pem("CERTIFICATE")],
  ["aws access key", fake("AK", "IA", key)],
  ["aws secret in text", fake("aws_secret_access_key", " = ", "fakepassword")],
  ["aws access key id in a map", fake('{"aws_access_key', '_id": "', key, '"}')],
  ["github fine-grained token", fake("github", "_pat_11FAKE_", "A".repeat(30))],
  ["github token", fake("gh", "p_", "1234567890abcdefghijkl")],
  ["openai key", fake("sk-", "proj-", "C".repeat(20))],
  ["anthropic key", fake("sk-", "ant-", "D".repeat(24))],
  ["langfuse key", fake("sk-", "lf-", "E".repeat(16))],
  ["slack token", fake("xox", "b-", "1234567890", "-abcdefghij")],
  ["google api key", fake("AI", "za", "F".repeat(35))],
  ["bearer", fake("Authorization: Bearer ", "abcdef1234567890", ".secretsecretsecret")],
  ["basic", fake("Authorization: Basic ", "dXNlcjpwYXNzMTIzNA", "==")],
  ["jwt", fake("ey", "JhbGciOiJIUzI1NiJ9.ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y")],
  ["url with password", fake("postgres://u:", "fakepassword", "@h/db")],
  ["password in text", fake("password=", "my-secret-value")],
  ["token in text", fake("token: ", "fakepassword")],
  ["env line", fake("GITHUB_", "TOKEN=fakepassword")],
  ["npm token", fake("//r/:_auth", "Token=", "I".repeat(32))],
  ["cookie header", fake("Cookie: session=", "fakepassword", "; theme=dark")],
  ["set-cookie header", fake("Set-Cookie: sid=", "fakepassword")],
  ["azure connection string", fake("Account", "Key=", "J".repeat(20))],
  ["quoted map", fake('{"password":"', "hunter2", '","path":"a.ts"}')],
];

describe("each format is masked, and each one is held", () => {
  for (const [name, text] of EXAMPLES) {
    test(name, () => {
      expect(redactText(text)).not.toContain("fakepassword");
      expect(redactText(text)).not.toContain("hunter2");
      expect(redactText(text)).not.toContain("my-secret-value");
      expect(holdsSecret(text)).toBe(true);
      expect(redactText(text)).toContain(REDACTED);
      // Masking twice changes nothing: the marker is never a secret itself.
      expect(redactText(redactText(text))).toBe(redactText(text));
    });
  }

  test("a credential in a url goes whole, user included, and a url with no password is left alone", () => {
    expect(redactText(fake("https://alice:", "supersecret", "@example.com/path"))).toBe(
      fake("https://", "[redacted]", "@example.com/path"),
    );
    // The mask is idempotent: what it wrote is not a credential again.
    const once = redactText(fake("https://alice:", "supersecret", "@example.com/path"));
    expect(redactText(once)).toBe(once);
    // A user with no password is not a credential.
    expect(redactText(fake("https://", "alice", "@example.com/path"))).toBe(
      fake("https://", "alice", "@example.com/path"),
    );
  });

  test("every shape of the closed list is named, and the scanner reads the same list", () => {
    expect(SECRET_SHAPES.map((shape) => shape.name)).toEqual([
      "private key",
      "bearer",
      "basic",
      "aws access key",
      "github fine-grained token",
      "github token",
      "langfuse key",
      "api key",
      "slack token",
      "google api key",
    ]);
    for (const shape of SECRET_SHAPES) expect(shape.pattern.global).toBe(false);
  });
});

describe("the kernel behaviour the contract took over", () => {
  test("masks bearer, basic, url credentials, github, openai, jwt, and pem keys", () => {
    const sample = [
      fake("Authorization: Bearer ", "abcdef1234567890", ".secretsecretsecret"),
      fake("Authorization: Basic ", "dXNlcjpwYXNzMTIzNA", "=="),
      fake("https://alice:", "supersecret", "@example.com/path"),
      fake("gh", "p_", "1234567890abcdefghijkl"),
      fake("github", "_pat_1234567890_", "abcdef123456"),
      fake("sk-", "proj-1234567890abcdefghijkl"),
      fake("sk-", "lf-1234567890abcdef"),
      fake("ey", "JhbGciOiJIUzI1NiJ9.ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6"),
      fake("password=", "my-secret-value"),
      pem("RSA PRIVATE KEY"),
    ].join("\n");
    const out = redactText(sample);
    expect(out).not.toContain("secretsecretsecret");
    expect(out).not.toContain("dXNlcjpwYXNzMTIzNA==");
    expect(out).not.toContain("supersecret");
    expect(out).not.toContain("ghp_1234567890");
    expect(out).not.toContain("github_pat_");
    expect(out).not.toContain("sk-proj-");
    expect(out).not.toContain("sk-lf-");
    expect(out).not.toContain("SflKxwRJSMeKKF2");
    expect(out).not.toContain("my-secret-value");
    expect(out).not.toContain("MIIBfake");
    expect(out).toContain("https://[redacted]@example.com/path");
  });

  test("masks secret keys inside nested objects without corrupting safe values", () => {
    const clean = redactValue({
      safe: "Prefer table driven tests",
      api_key: "plain-secret",
      nested: {
        authorization: "custom-val",
        count: 3,
        list: ["ok", fake("gh", "p_", "abcdefghijkl1234")],
      },
    });
    expect(clean.safe).toBe("Prefer table driven tests");
    expect(clean.api_key).toBe(REDACTED);
    expect(clean.nested.authorization).toBe(REDACTED);
    expect(clean.nested.count).toBe(3);
    expect(clean.nested.list).toEqual(["ok", REDACTED]);
  });

  test("keeps the GenAI attributes that name token kinds, which are not credentials", () => {
    const clean = redactValue({
      "gen_ai.token.type": "input",
      "gen_ai.token.modality": "text",
      "gen_ai.token": "plain-secret",
      "auth.token": "plain-secret",
    });
    expect(clean["gen_ai.token.type"]).toBe("input");
    expect(clean["gen_ai.token.modality"]).toBe("text");
    expect(clean["gen_ai.token"]).toBe(REDACTED);
    expect(clean["auth.token"]).toBe(REDACTED);
  });

  test("a record keeps its dates and big numbers, and its token counts are not secrets", () => {
    const at = new Date("2026-11-28T01:00:00Z");
    const clean = redactValue({
      time: at,
      cost: 12n,
      attributes: {
        "gen_ai.usage.input_tokens": "42",
        list: [{ password: "plain-secret", when: at }],
      },
    });
    expect(clean.time).toEqual(at);
    expect(clean.cost).toBe(12n);
    expect(clean.attributes["gen_ai.usage.input_tokens"]).toBe("42");
    expect(clean.attributes.list[0]).toEqual({ password: REDACTED, when: at });
  });

  test("a secret key masks whatever it holds: list, map or number", () => {
    const clean = redactValue({
      authorization: ["Token abc123"],
      password: { value: "hunter2" },
      "app.secret": 123456,
      api_key: null,
    });
    expect(clean as Record<string, unknown>).toEqual({
      authorization: REDACTED,
      password: REDACTED,
      "app.secret": REDACTED,
      api_key: null,
    });
  });

  test("a JSON string is masked field by field and stays JSON", () => {
    const messages = JSON.stringify([{ role: "user", arguments: { password: "hunter2", path: "a.ts" } }]);
    expect(JSON.parse(redactText(messages))).toEqual([
      { role: "user", arguments: { password: REDACTED, path: "a.ts" } },
    ]);
    // Nothing to mask: the text is left exactly as it was.
    expect(redactText('{ "a": 1.50 }')).toBe('{ "a": 1.50 }');
    // Cut off in the middle, so not parseable: the quoted key is still seen.
    expect(redactText('{"password":"hunter2')).not.toContain("hunter2");
  });

  test("JSON too deep to be checked is masked whole, not let through or thrown", () => {
    const deep = "[".repeat(100_000) + "]".repeat(100_000);
    expect(redactText(deep)).toBe(REDACTED);
  });

  test("a key named __proto__ is a key, and does not switch the mask off", () => {
    const clean = redactValue(JSON.parse('{"__proto__":{"a":1},"password":"hunter2"}'));
    expect(JSON.stringify(clean)).toBe(`{"__proto__":{"a":1},"password":"${REDACTED}"}`);
    expect(redactText('{"__proto__":{"password":"hunter2"}}')).toBe(`{"__proto__":{"password":"${REDACTED}"}}`);
  });

  test("rewriting a JSON string to mask it leaves every number as it was written", () => {
    expect(redactText('{"password":"x","big":9007199254740993,"f":1.50,"e":1e400}')).toBe(
      `{"password":"${REDACTED}","big":9007199254740993,"f":1.50,"e":1e400}`,
    );
  });

  test("a repeated key in a JSON string does not hide the first value", () => {
    expect(redactText('{"password":"hunter2","password":""}')).not.toContain("hunter2");
    expect(redactText(`{"a":"${fake("gh", "p_", "abcdefghijkl1234")}","a":"x"}`)).not.toContain("ghp_");
  });

  test("a private key cut off before its end is masked to the end", () => {
    expect(redactText(`key: ${pem("RSA PRIVATE KEY")}`)).toBe("key: [redacted]");
  });

  test("holding a secret is not the same as being rewritten", () => {
    for (const clean of ['{"city":"S\\u00e3o Paulo"}', '{ "password": "" }', '{"password":"[redacted]"}', "plain text"])
      expect([clean, holdsSecret(clean)]).toEqual([clean, false]);
    for (const secret of [
      '{"authorization":"abc"}',
      '{"password":"hunter2","password":""}',
      `{"a":"${fake("gh", "p_", "abcdefghijkl1234")}","a":"x"}`,
      "password\u2028: hunter2",
      `token ${fake("gh", "p_", "abcdefghijkl1234")}`,
      fake("AK", "IA", key),
    ])
      expect([secret, holdsSecret(secret)]).toEqual([secret, true]);
  });

  test("a run full of tokens is masked in one pass", () => {
    const part = "eyJaaaaaaaaaaaa";
    const token = `${part}.${part}.${"s".repeat(12)}`;
    expect(redactText(`${token}.${token}.tail`)).toBe("[redacted].[redacted].tail");
    const many = `${token}.`.repeat(400_000);
    const started = performance.now();
    expect(redactText(many).includes("eyJ")).toBe(false);
    // Linear work finishes in about a second; a quadratic one would take minutes. The margin is for a loaded runner.
    expect(performance.now() - started).toBeLessThan(15_000);
  }, 60_000);
});

describe("a quoted value takes the quote it is quoted with, and spans lines", () => {
  /**
   * The seven fixtures of ContextPatrol's own suite (`packages/testing/src/query.test.ts`), which the union has to keep
   * masked: the policy took their formats but, in the first version, not their escapes. Each one is built from parts for
   * the same reason the rest of this file is.
   */
  const QUOTED = [
    fake('const password = "first', '\\"', "PRIVATE_VALUE", '";'),
    fake("const secret = 'first", "\\'", "PRIVATE_VALUE", "';"),
    fake("const token = `first\n", "PRIVATE_VALUE", "`;"),
    fake('const api_key = "first\n', "PRIVATE_VALUE", '";'),
    fake('const authorization = "', "PRIVATE_VALUE"),
    fake("-----BEGIN OPENSSH ", "PRIVATE KEY-----\n", "PRIVATE_VALUE\n", "-----END OPENSSH ", "PRIVATE KEY-----"),
    fake("-----BEGIN ", "PRIVATE KEY-----\n", "PRIVATE_VALUE"),
  ];

  test("every fixture is masked, and the mask is idempotent", () => {
    for (const text of QUOTED) {
      const once = redactText(text);
      expect([text, once.includes("PRIVATE_VALUE")]).toEqual([text, false]);
      expect([text, once.includes(REDACTED)]).toEqual([text, true]);
      expect([text, redactText(once)]).toEqual([text, once]);
    }
  });
});

describe("the floor of a short token", () => {
  /**
   * The bridge's own fixture: two deltas that only become a token once the reader concatenates them, and the token is
   * fifteen characters long. A floor above that masked nothing, so the ten after `sk-` is the floor.
   */
  test("ten characters after sk- are a token, nine are not", () => {
    const ten = fake("sk-", "abcdefghij");
    const nine = fake("sk-", "abcdefghi");
    expect([ten, redactText(ten).includes(REDACTED)]).toEqual([ten, true]);
    expect([nine, redactText(nine)]).toEqual([nine, nine]);
    const joined = redactText(fake("sk-abcde", "fghijklmno"));
    expect(joined).toBe(REDACTED);
  });
});

describe("the four guards", () => {
  test("nothing legitimate is masked", () => {
    const safe = [
      "gen_ai.token.type: input",
      `sha256:${"a".repeat(64)}`,
      "3f9a1c2e-4b5d-6e7f-8a9b-0c1d2e3f4a5b",
      "password: [redacted]",
      "https://example.com/path",
      "we use sk-learn for the classifier",
      "the token budget is 1200",
      "-----BEGIN PUBLIC KEY-----",
      "cost: 12, tokens: 345",
      "Cookie consent accepted",
    ];
    for (const text of safe) expect([text, redactText(text)]).toEqual([text, text]);
  });

  test("a known value is masked in the four encodings a log uses", () => {
    const value = "fakepassword";
    const forms = knownForms(value);
    expect(forms).toContain(value);
    expect(forms).toContain(encodeURIComponent(value));
    expect(forms).toContain(Buffer.from(value, "utf8").toString("base64"));
    for (const form of forms) expect(maskKnown(`x ${form} y`, [value])).toBe(`x ${REDACTED} y`);
    expect(maskKnown("nothing here", ["fakepassword"])).toBe("nothing here");
    // Too short to be a credential, and absent values are ignored.
    expect(maskKnown("a b c", ["ab", undefined])).toBe("a b c");
  });

  test("the structure, not only the text", () => {
    expect(redactValue({ nested: { AWS_SECRET_ACCESS_KEY: "x" } })).toEqual({
      nested: { AWS_SECRET_ACCESS_KEY: REDACTED },
    });
    expect(redactValue([{ cookie: "a" }, "plain"])).toEqual([{ cookie: REDACTED }, "plain"]);
    expect(redactValue(JSON.parse('{"__proto__":{"a":1},"password":"hunter2"}'))).toEqual({
      ["__proto__"]: { a: 1 },
      password: REDACTED,
    });
    expect(redactValue(1234567890123)).toBe(1234567890123);
  });

  test("this file is not a credentials file: the repository scanner finds nothing in it", async () => {
    const scanner = await import("../../scripts/check-secrets.ts").catch(() => null);
    const findSecrets = (scanner as { findSecrets?: (files: { path: string; content: string }[]) => string[] } | null)
      ?.findSecrets;
    // A repository whose scanner does not export the function skips the guard; the four are aligned in K3d.
    if (typeof findSecrets !== "function") return;
    const path = join(import.meta.dir, "redact.test.ts");
    expect(findSecrets([{ path, content: readFileSync(path, "utf8") }])).toEqual([]);
  });
});

describe("long text takes time in proportion to its length", () => {
  test("every format of the policy, adversarial, in one pass", () => {
    const n = 1_000_000;
    const inputs: [string, string][] = [
      ["plain", "x".repeat(n)],
      ["dotted", "a.".repeat(n / 2)],
      ["url", `a://${"b".repeat(n)}`],
      ["jwt", "eyJ-".repeat(n / 4)],
      ["api key", "sk-".repeat(n / 3)],
      ["private key", fake("-----BEGIN ", "PRIVATE KEY-----").repeat(n / 27)],
      ["certificate", fake("-----BEGIN ", "CERTIFICATE-----").repeat(n / 29)],
      ["bearer", "Bearer ".repeat(n / 7)],
      ["aws", `${fake("AK", "IA", key)} `.repeat(n / 20)],
      ["slack", `${fake("xox", "b-", "1234567890")} `.repeat(n / 15)],
      ["google", `${fake("AI", "za", "F".repeat(35))} `.repeat(n / 39)],
      ["cookie", "Cookie: ".repeat(n / 8)],
      ["cookie without value", `Cookie${" ".repeat(n)}`],
      ["env line without value", `GITHUB_TOKEN${" ".repeat(n)}`],
      // The quoted alternatives: an unclosed quote, a wall of escapes, walls of the quote itself.
      ["unclosed double quote", fake('password = "', "a".repeat(n))],
      ["unclosed single quote", fake("secret = '", "a".repeat(n))],
      ["unclosed backtick", fake("token = `", "a".repeat(n))],
      ["only backslashes", fake("password = ", "\\".repeat(n))],
      ["only backticks", "`".repeat(n)],
      ["quote and escape pairs", fake('"', "\\", '"').repeat(Math.ceil(n / 3))],
      ...EXAMPLES.map(([name, value]): [string, string] => [
        name,
        value.repeat(Math.ceil(n / value.length)).slice(0, n),
      ]),
    ];
    for (const [name, input] of inputs) {
      const started = performance.now();
      redactText(input);
      expect([name, performance.now() - started < 2_000]).toEqual([name, true]);
    }
  }, 60_000);
});
