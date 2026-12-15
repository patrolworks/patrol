import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { StoreError } from "../../packages/store/src/index.ts";
import { tempStore } from "./helpers.ts";

const encoder = new TextEncoder();

describe("artifacts", () => {
  test("an artifact is written once with its digest and read back unchanged", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const artifact = fixture.store.putArtifact({
        cardKey: "card-1",
        kind: "patch",
        data: encoder.encode("diff --git a/x b/x\n"),
      });
      expect(artifact.size).toBe(19);
      expect(artifact.sha256).toHaveLength(64);
      const read = fixture.store.getArtifact(artifact.id);
      expect(read?.sha256).toBe(artifact.sha256);
      expect(new TextDecoder().decode(read?.data)).toBe("diff --git a/x b/x\n");
      expect(fixture.store.getArtifact("absent")).toBeNull();
    } finally {
      fixture.cleanup();
    }
  });

  test("an artifact cannot be updated or deleted, even from another connection", () => {
    const fixture = tempStore();
    const other = new Database(fixture.path, { readwrite: true });
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const artifact = fixture.store.putArtifact({
        cardKey: "card-1",
        kind: "receipt",
        data: encoder.encode("{}"),
      });
      const failure = (run: () => unknown): string => {
        try {
          run();
        } catch (error) {
          const message = error instanceof Error ? error.message : "";
          if (message.includes("artifacts are immutable")) return "immutable";
          return error instanceof StoreError ? error.code : "other";
        }
        return "none";
      };
      expect(
        failure(() => other.exec(`update artifacts set sha256 = 'x' where id = '${artifact.id}'`)),
      ).toBe("immutable");
      expect(failure(() => other.exec(`delete from artifacts where id = '${artifact.id}'`))).toBe(
        "immutable",
      );
      expect(fixture.store.getArtifact(artifact.id)?.sha256).toBe(artifact.sha256);
    } finally {
      other.close();
      fixture.cleanup();
    }
  });
});
