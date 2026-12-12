import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/** The fake modules: a static provider, a scoped provider and a consumer of both. */
export const FAKES = {
  "provider-static": "fake-static",
  "provider-scoped": "fake-scoped",
  consumer: "fake-consumer",
} as const;

export type FakeKind = keyof typeof FAKES;

/** Copies one fake module into `directory`, ready to be a module root (manifest and `fake.ts`). */
export function writeFakeModule(kind: FakeKind, directory: string): string {
  mkdirSync(directory, { recursive: true });
  cpSync(join(import.meta.dir, kind), directory, { recursive: true });
  // The copy lives outside this tree, so its import of the config contract becomes absolute.
  const config = join(import.meta.dir, "..", "..", "config", "config.ts");
  const source = readFileSync(join(import.meta.dir, "fake.ts"), "utf8").replace(
    '"../../config/config.ts"',
    JSON.stringify(config),
  );
  writeFileSync(join(directory, "fake.ts"), source);
  return directory;
}
