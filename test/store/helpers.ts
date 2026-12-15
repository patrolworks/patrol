import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore, type Store } from "../../packages/store/src/index.ts";

export interface TempStore {
  directory: string;
  path: string;
  store: Store;
  cleanup: () => void;
}

/** A store in a temporary directory; every test creates and removes its own database. */
export function tempStore(options: { now?: () => number } = {}): TempStore {
  const directory = mkdtempSync(join(tmpdir(), "patrol-store-"));
  const path = join(directory, "patrol.db");
  let clock = 1_000;
  const now = options.now ?? (() => (clock += 1));
  const store = openStore(path, { now });
  return {
    directory,
    path,
    store,
    cleanup: () => {
      store.close();
      rmSync(directory, { recursive: true, force: true });
    },
  };
}
