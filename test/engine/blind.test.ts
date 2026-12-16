import { describe, expect, test } from "bun:test";
import { createHash, createHmac } from "node:crypto";
import { chmodSync, lstatSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  blindKeyPath,
  EngineError,
  ensureBlindKey,
  loadBlindKey,
  opaqueCandidateId,
  opaqueIdsFor,
} from "../../packages/engine/src/index.ts";

function tempDir(): { dir: string; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "patrol-blind-"));
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof EngineError ? error.code : "other";
  }
  return "none";
}

const BASE = {
  cardKey: "C-1",
  generation: 1,
  round: 1,
  rubricDigest: "r".repeat(64),
};

describe("blind key", () => {
  test("a fresh stateDir gets a 32-byte owner-only key", () => {
    const state = tempDir();
    try {
      const key = ensureBlindKey(state.dir);
      expect(key.length).toBe(32);
      const stat = lstatSync(blindKeyPath(state.dir));
      expect(stat.isFile()).toBe(true);
      expect(stat.isSymbolicLink()).toBe(false);
      expect(stat.mode & 0o777).toBe(0o600);
      // Reopening the same stateDir returns the same key.
      expect(loadBlindKey(state.dir).equals(key)).toBe(true);
      expect(ensureBlindKey(state.dir).equals(key)).toBe(true);
    } finally {
      state.cleanup();
    }
  });

  test("the strict loader refuses an absent key instead of creating one", () => {
    const state = tempDir();
    try {
      expect(codeOf(() => loadBlindKey(state.dir))).toBe("blind");
      expect(lstatSync(blindKeyPath(state.dir), { throwIfNoEntry: false })).toBeUndefined();
    } finally {
      state.cleanup();
    }
  });

  test("an existing key with loose permissions fails closed without reading it", () => {
    const state = tempDir();
    try {
      ensureBlindKey(state.dir);
      chmodSync(blindKeyPath(state.dir), 0o644);
      expect(codeOf(() => loadBlindKey(state.dir))).toBe("blind");
      chmodSync(blindKeyPath(state.dir), 0o600);
      expect(ensureBlindKey(state.dir).length).toBe(32);
    } finally {
      state.cleanup();
    }
  });

  test("a symlink, a short file and a missing parent fail closed", () => {
    const state = tempDir();
    try {
      const target = tempDir();
      try {
        writeFileSync(join(target.dir, "real"), Buffer.alloc(32, 7));
        // Owner-only target: only the symlink check itself may refuse this key.
        chmodSync(join(target.dir, "real"), 0o600);
        symlinkSync(join(target.dir, "real"), blindKeyPath(state.dir));
        expect(codeOf(() => loadBlindKey(state.dir))).toBe("blind");
      } finally {
        target.cleanup();
      }
    } finally {
      state.cleanup();
    }

    const short = tempDir();
    try {
      writeFileSync(blindKeyPath(short.dir), Buffer.alloc(16, 7));
      chmodSync(blindKeyPath(short.dir), 0o600);
      expect(codeOf(() => loadBlindKey(short.dir))).toBe("blind");
    } finally {
      short.cleanup();
    }

    expect(codeOf(() => loadBlindKey(join(state.dir, "no-such-dir")))).toBe("blind");
  });

  test("errors never carry the key value", () => {
    const state = tempDir();
    try {
      const key = ensureBlindKey(state.dir);
      const hex = key.toString("hex");
      const leakFree = (run: () => unknown): void => {
        try {
          run();
          throw new Error("expected a blind error");
        } catch (error) {
          expect(error).toBeInstanceOf(EngineError);
          const message = (error as Error).message;
          expect(message).not.toContain(hex);
          expect(message).not.toContain(key.toString("base64"));
        }
      };
      chmodSync(blindKeyPath(state.dir), 0o644);
      leakFree(() => loadBlindKey(state.dir));
      chmodSync(blindKeyPath(state.dir), 0o600);
      writeFileSync(blindKeyPath(state.dir), Buffer.alloc(16, 7));
      leakFree(() => loadBlindKey(state.dir));
      // A corrupt file's own bytes must not be quoted back either.
      try {
        loadBlindKey(state.dir);
      } catch (error) {
        expect((error as Error).message).not.toContain(Buffer.alloc(16, 7).toString("hex"));
      }
    } finally {
      state.cleanup();
    }
  });
});

describe("opaque candidate ids", () => {
  test("ids are c-prefixed 64-bit HMACs, never slots, distinct per slot", () => {
    const state = tempDir();
    try {
      const key = ensureBlindKey(state.dir);
      const ids = opaqueIdsFor(key, BASE, ["A", "B", "C"]);
      expect(ids.size).toBe(3);
      for (const [slot, id] of ids) {
        expect(id).toMatch(/^c-[0-9a-f]{16}$/);
        expect(id).not.toBe(slot);
        const expected = `c-${createHmac("sha256", key)
          .update(`patrol-candidate:v1:C-1:1:1:${"r".repeat(64)}:${slot}`)
          .digest("hex")
          .slice(0, 16)}`;
        expect(id).toBe(expected);
      }
      // Same key reopens to the same ids; a different key gives different ids.
      const again = opaqueIdsFor(loadBlindKey(state.dir), BASE, ["A", "B", "C"]);
      expect([...again.values()]).toEqual([...ids.values()]);
      const other = tempDir();
      try {
        const different = opaqueIdsFor(ensureBlindKey(other.dir), BASE, ["A", "B", "C"]);
        expect([...different.values()]).not.toEqual([...ids.values()]);
      } finally {
        other.cleanup();
      }
    } finally {
      state.cleanup();
    }
  });

  test("a public sha256 over the envelope material cannot recover the slot", () => {
    const state = tempDir();
    try {
      const key = ensureBlindKey(state.dir);
      const id = opaqueCandidateId(key, { ...BASE, slot: "B" });
      for (const slot of ["A", "B", "C"]) {
        const guess = createHash("sha256")
          .update(`patrol-candidate:v1:C-1:1:1:${"r".repeat(64)}:${slot}`)
          .digest("hex")
          .slice(0, 16);
        expect(`c-${guess}`).not.toBe(id);
      }
    } finally {
      state.cleanup();
    }
  });

  test("non-slot inputs are refused", () => {
    const state = tempDir();
    try {
      const key = ensureBlindKey(state.dir);
      expect(codeOf(() => opaqueCandidateId(key, { ...BASE, slot: "reviewer" }))).toBe("blind");
      expect(codeOf(() => opaqueCandidateId(key, { ...BASE, slot: "" }))).toBe("blind");
    } finally {
      state.cleanup();
    }
  });
});
