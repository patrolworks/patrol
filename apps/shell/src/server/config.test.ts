import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadShellConfig } from "./config.ts";

test("loads a valid shell configuration", () => {
  const dir = mkdtempSync(join(tmpdir(), "shell-config-"));
  try {
    const file = join(dir, "shell.yaml");
    writeFileSync(
      file,
      "shell:\n  host: 127.0.0.1\n  port: 3210\n  trusted_hosts: [example.test]\nmodules:\n  sample: { url: 'https://example.test' }\n",
    );
    expect(loadShellConfig(file)).toEqual({
      shell: { host: "127.0.0.1", port: 3210, trusted_hosts: ["example.test"] },
      modules: { sample: { url: "https://example.test" } },
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rejects unknown keys and non-HTTP module URLs", () => {
  const dir = mkdtempSync(join(tmpdir(), "shell-config-"));
  try {
    const file = join(dir, "shell.yaml");
    writeFileSync(file, "shell: { host: localhost, port: 3210, trusted_hosts: [], unexpected: true }\nmodules: {}\n");
    expect(() => loadShellConfig(file)).toThrow();
    writeFileSync(
      file,
      "shell: { host: localhost, port: 3210, trusted_hosts: [] }\nmodules: { sample: { url: 'file:///etc/passwd' } }\n",
    );
    expect(() => loadShellConfig(file)).toThrow();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
