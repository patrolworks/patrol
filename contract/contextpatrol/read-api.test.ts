import { expect, test } from "bun:test";
import fixture from "./read-api.example.json" with { type: "json" };

test("read API examples describe repositories, snapshots and their documents", () => {
  expect(fixture.repositories.repositories[0]).toMatchObject({
    repo: "example/project",
    snapshots: 1,
    latest: { sha: "0123456789012345678901234567890123456789", at: "2026-01-01T00:00:00Z" },
  });
  expect(fixture.snapshots.snapshots[0]).toMatchObject({ files: 1, imports: 0, cycles: 0 });
  expect(fixture.snapshots.next).toBeNull();
  expect(fixture.snapshot.summary).toEqual({ files: 1, imports: 0, cycles: 0, signals: ["typescript"] });
  expect(fixture.snapshot.documents).toEqual([{ path: "src/main.ts", kind: "typescript", bytes: 16 }]);
});
