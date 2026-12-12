import { expect, test } from "bun:test";
import { findSecrets } from "./check-secrets.ts";

const name = (...parts: string[]) => parts.join("");
const hit = (path: string, content = "") => findSecrets([{ path, content }]);

test("a private key, a GitHub token and an AWS key are refused", () => {
  expect(hit("a.txt", ["-----BEGIN ", "PRIVATE KEY-----"].join(""))).toEqual(["a.txt"]);
  expect(hit("a.txt", ["gh", "p_", "a".repeat(36)].join(""))).toEqual(["a.txt"]);
  expect(hit("a.txt", ["AK", "IA", "A".repeat(16)].join(""))).toEqual(["a.txt"]);
});

test("a tracked file named like a secrets file, a certificate or a key is refused", () => {
  for (const path of ["shell-secrets.env", "config/omnipatrol-secrets.env", "tls/server.pem", "id.key"]) {
    expect(hit(path)).toEqual([path]);
  }
  expect(hit("secrets.example.md", "how to write the file")).toEqual([]);
});

test("a token, a password or a database URL with a credential is refused, a placeholder is not", () => {
  expect(hit("notes.md", name("PATROL_SHELL", "_TOKEN=Zm9vYmFyYmF6cXV4"))).toEqual(["notes.md"]);
  expect(hit("notes.md", name("PATROL_OMNIPATROL", "_PASSWORD=hunter2hunter2"))).toEqual(["notes.md"]);
  expect(hit("notes.md", name("PATROL_SHELL", "_DATABASE_URL=postgres://shell:s3cr3tvalue@example.com/shell"))).toEqual(
    ["notes.md"],
  );
  expect(hit("notes.md", name("PATROL_SHELL", "_TOKEN=<token>"))).toEqual([]);
  expect(hit("notes.md", name("PATROL_SHELL", "_DATABASE_URL=postgres://postgres@127.0.0.1:5432/postgres"))).toEqual(
    [],
  );
  expect(hit("notes.md", name("PATROL_SHELL", "_DATABASE_URL=postgres://user:password@localhost/db"))).toEqual([]);
  expect(hit("notes.md", name("PATROL_SHELL", "_TOKEN=$", "{TOKEN}"))).toEqual([]);
});
