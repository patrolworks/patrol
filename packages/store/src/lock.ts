import { closeSync, openSync, readFileSync, rmSync, writeSync } from "node:fs";
import { StoreError } from "./errors.ts";

/**
 * One writer per database file, enforced next to the database itself.
 *
 * SQLite serialises statements, but it cannot tell two Patrol processes apart: the lock file names the writer, and
 * a second one is refused with a clear error instead of waiting forever on `busy_timeout`. A lock left by a process
 * that is gone is reclaimed, so a crash does not make the store unusable.
 */
export function acquireWriterLock(databasePath: string): () => void {
  const lockPath = `${databasePath}.lock`;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const handle = openSync(lockPath, "wx");
      try {
        writeSync(handle, `${process.pid}\n`);
      } finally {
        closeSync(handle);
      }
      return () => rmSync(lockPath, { force: true });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
        throw new StoreError("lock", "the store lock could not be created");
      }
    }
    if (!lockIsStale(lockPath)) {
      throw new StoreError("lock", "another writer holds the store");
    }
    rmSync(lockPath, { force: true });
  }
  throw new StoreError("lock", "another writer holds the store");
}

function lockIsStale(lockPath: string): boolean {
  let raw: string;
  try {
    raw = readFileSync(lockPath, "utf8").trim();
  } catch {
    return true;
  }
  const pid = Number(raw);
  if (!Number.isInteger(pid) || pid <= 0) return true;
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ESRCH";
  }
}
