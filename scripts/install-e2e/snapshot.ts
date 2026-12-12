/** Compare installation files without printing their contents, including private environment files. */
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync } from "node:fs";
import { join } from "node:path";

export function installationSnapshot(home: string): string {
  const digest = createHash("sha256");
  const visit = (path: string, name: string) => {
    const info = lstatSync(path);
    digest.update(`${name}\0${info.mode & 0o777}\0`);
    if (info.isSymbolicLink()) digest.update(`link:${readlinkSync(path)}\0`);
    else if (info.isFile()) digest.update(readFileSync(path)).update("\0");
    else if (info.isDirectory())
      for (const entry of readdirSync(path).sort()) {
        if (entry !== "logs") visit(join(path, entry), `${name}/${entry}`);
      }
  };
  for (const root of [".patrol", ".config/patrol"]) {
    const path = join(home, root);
    if (existsSync(path)) visit(path, root);
  }
  return digest.digest("hex");
}
