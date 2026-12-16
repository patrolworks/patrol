/**
 * Blind review identity: the installation-local secret and the opaque candidate ids derived from it.
 *
 * The key lives in one file in the state directory (`blind.key`, 32 random bytes, owner-only 0600,
 * created once). It is never written to the repository, an envelope, a receipt, a score, a selection,
 * a log or an error: only the derived ids leave this module. Without the key, an opaque id cannot be
 * mapped back to its slot; with the same key, the same ids are recomputed after a restart.
 */

import { createHmac, randomBytes } from "node:crypto";
import { closeSync, fsyncSync, lstatSync, openSync, readFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { EngineError } from "./errors.ts";

export const BLIND_KEY_FILE = "blind.key";
const BLIND_KEY_BYTES = 32;
const BLIND_KEY_MODE = 0o600;
const OPAQUE_HEX_CHARS = 16;
const OPAQUE_DOMAIN = "patrol-candidate:v1";

export interface OpaqueIdInput {
  cardKey: string;
  generation: number;
  round: number;
  rubricDigest: string;
  slot: string;
}

export function blindKeyPath(stateDir: string): string {
  return join(stateDir, BLIND_KEY_FILE);
}

function fail(message: string): never {
  // The key value never appears in an error: only the fact that it is missing,
  // unreadable, corrupt or too visible.
  throw new EngineError("blind", message);
}

function checkKeyFile(path: string): void {
  let stat: ReturnType<typeof lstatSync>;
  try {
    stat = lstatSync(path);
  } catch (error) {
    const code = error instanceof Error && "code" in error ? String(error.code) : "error";
    fail(`blind key ${JSON.stringify(BLIND_KEY_FILE)} is unreadable (${code})`);
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    fail(`blind key ${JSON.stringify(BLIND_KEY_FILE)} must be a regular file`);
  }
  if ((stat.mode & 0o777) !== BLIND_KEY_MODE) {
    fail(`blind key ${JSON.stringify(BLIND_KEY_FILE)} must be owner-only (0600)`);
  }
}

/** Load the installation-local blind key, failing closed when it is absent. */
export function loadBlindKey(stateDir: string): Buffer {
  const path = blindKeyPath(stateDir);
  checkKeyFile(path);
  return checkKeyBytes(path);
}

/**
 * Load the blind key, creating it once race-safely when absent. Only a run that starts no
 * execution yet may create the key; anything resuming persisted executions uses the strict
 * loader, so a changed or removed key fails closed instead of issuing fresh identities.
 */
export function ensureBlindKey(stateDir: string): Buffer {
  const path = blindKeyPath(stateDir);
  try {
    const fd = openSync(path, "wx", BLIND_KEY_MODE);
    try {
      writeSync(fd, randomBytes(BLIND_KEY_BYTES));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    return checkKeyBytes(path);
  } catch (error) {
    if (!(error instanceof Error && "code" in error && String(error.code) === "EEXIST")) {
      const code = error instanceof Error && "code" in error ? String(error.code) : "error";
      fail(`blind key ${JSON.stringify(BLIND_KEY_FILE)} cannot be created (${code})`);
    }
  }
  checkKeyFile(path);
  return checkKeyBytes(path);
}

function checkKeyBytes(path: string): Buffer {
  let bytes: Buffer;
  try {
    bytes = readFileSync(path);
  } catch (error) {
    const code = error instanceof Error && "code" in error ? String(error.code) : "error";
    fail(`blind key ${JSON.stringify(BLIND_KEY_FILE)} is unreadable (${code})`);
  }
  if (bytes.length !== BLIND_KEY_BYTES) {
    fail(`blind key ${JSON.stringify(BLIND_KEY_FILE)} is corrupt`);
  }
  return bytes;
}

/**
 * The opaque id of one candidate: `c-` plus 64 bits of HMAC-SHA256 over the card, generation,
 * round, rubric digest and slot. The slot never appears in the output.
 */
export function opaqueCandidateId(key: Uint8Array, input: OpaqueIdInput): string {
  if (!/^[ABC]$/.test(input.slot)) {
    throw new EngineError(
      "blind",
      `cannot derive an opaque id for slot ${JSON.stringify(input.slot)}`,
    );
  }
  const material = [
    OPAQUE_DOMAIN,
    input.cardKey,
    String(input.generation),
    String(input.round),
    input.rubricDigest,
    input.slot,
  ].join(":");
  const hex = createHmac("sha256", key).update(material).digest("hex").slice(0, OPAQUE_HEX_CHARS);
  const id = `c-${hex}`;
  if (!/^c-[0-9a-f]{16}$/.test(id) || input.slot === id) {
    throw new EngineError("blind", "opaque candidate id is malformed");
  }
  return id;
}

/** Opaque ids for every slot, failing explicitly when two slots collide. */
export function opaqueIdsFor(
  key: Uint8Array,
  input: Omit<OpaqueIdInput, "slot">,
  slots: readonly string[],
): Map<string, string> {
  const ids = new Map<string, string>();
  const seen = new Map<string, string>();
  for (const slot of slots) {
    const id = opaqueCandidateId(key, { ...input, slot });
    const clash = seen.get(id);
    if (clash !== undefined) {
      throw new EngineError(
        "blind",
        `opaque candidate ids collide for slots ${JSON.stringify(clash)} and ${JSON.stringify(slot)}`,
      );
    }
    seen.set(id, slot);
    ids.set(slot, id);
  }
  return ids;
}
