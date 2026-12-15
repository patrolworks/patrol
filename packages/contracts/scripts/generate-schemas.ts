/** Writes the committed JSON Schema files from the TypeScript source of truth. */

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SCHEMAS, type SchemaName, schemaText } from "../src/schemas.ts";

const outDir = join(import.meta.dir, "..", "schemas");
mkdirSync(outDir, { recursive: true });
for (const name of Object.keys(SCHEMAS) as SchemaName[]) {
  writeFileSync(join(outDir, name), schemaText(name));
  console.log(`wrote schemas/${name}`);
}
