import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { openStoreReader } from "../../packages/store/src/index.ts";
import { tempStore } from "./helpers.ts";

describe("requests", () => {
  test("a request is consumed exactly once", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const id = fixture.store.enqueueRequest("start", "card-1", { reason: "first" });
      expect(fixture.store.openRequestCount("start")).toBe(1);

      const claimed = fixture.store.claimRequest("start");
      expect(claimed?.id).toBe(id);
      expect(claimed?.cardKey).toBe("card-1");
      expect(claimed?.outcome).toBe("claimed");
      expect(claimed?.claimedAt).not.toBeNull();
      expect(fixture.store.openRequestCount("start")).toBe(0);

      // The same request is never handed out twice, and another kind does not see it.
      expect(fixture.store.claimRequest("start")).toBeNull();
      expect(fixture.store.claimRequest("approve")).toBeNull();

      fixture.store.completeRequest(id, "started");
      expect(fixture.store.claimRequest("start")).toBeNull();
    } finally {
      fixture.cleanup();
    }
  });

  test("two connections contending for one request: the first wins, the second finds nothing", () => {
    const fixture = tempStore();
    const second = new Database(fixture.path, { readwrite: true });
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      fixture.store.enqueueRequest("start", "card-1");

      // The store holds an immediate transaction; a second connection cannot interleave a claim.
      const first = fixture.store.transaction(() => fixture.store.claimRequest("start"));
      expect(first).not.toBeNull();

      second.exec("pragma busy_timeout = 10");
      const rival = second
        .query(
          `update requests set claimed_at = 1 where id =
             (select id from requests where kind = 'start' and claimed_at is null order by id limit 1)
           returning id`,
        )
        .get();
      expect(rival).toBeNull();
      expect(fixture.store.openRequestCount("start")).toBe(0);
    } finally {
      second.close();
      fixture.cleanup();
    }
  });

  test("a claimed request is only completed once it was claimed", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const id = fixture.store.enqueueRequest("review", "card-1");
      fixture.store.completeRequest(id, "ignored-before-claim");
      const claimed = fixture.store.claimRequest("review");
      expect(claimed?.handledAt).toBeNull();
      expect(claimed?.outcome).toBe("claimed");
    } finally {
      fixture.cleanup();
    }
  });

  test("claimed unhandled requests are visible for crash recovery and the card view projects requests", () => {
    const fixture = tempStore();
    try {
      fixture.store.putCard({ key: "card-1", repo: "patrol", title: "Card" });
      const id = fixture.store.enqueueRequest("command", "card-1", {
        command: { kind: "stop", arg: null },
      });
      fixture.store.claimRequest("command");
      const stale = fixture.store.unhandledClaimedRequests("command");
      expect(stale.map((row) => row.id)).toEqual([id]);
      expect(stale[0]?.handledAt).toBeNull();
      fixture.store.completeRequest(id, "ok");
      expect(fixture.store.unhandledClaimedRequests("command")).toEqual([]);

      const writerView = fixture.store.cardView("card-1");
      expect(writerView?.requests).toHaveLength(1);
      expect(writerView?.requests[0]?.id).toBe(id);
      expect(writerView?.requests[0]?.kind).toBe("command");
      expect(writerView?.requests[0]?.payload).toEqual({
        command: { kind: "stop", arg: null },
      });
      expect(writerView?.requests[0]?.outcome).toBe("ok");
      expect(writerView?.requests[0]?.claimedAt).not.toBeNull();
      expect(writerView?.requests[0]?.handledAt).not.toBeNull();
      const reader = openStoreReader(fixture.path);
      try {
        expect(reader?.cardView("card-1")?.requests).toEqual(writerView?.requests);
      } finally {
        reader?.close();
      }
    } finally {
      fixture.cleanup();
    }
  });
});
