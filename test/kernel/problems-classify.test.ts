import { describe, expect, test } from "bun:test";
import { classify, PROBLEM_KINDS, signature } from "../../packages/kernel/src/problems.ts";

describe("problem classification", () => {
  test("a blocked step is never classified as infrastructure", () => {
    expect(classify("producer blocked: prerequisite reported")).toBe("blocked");
    expect(classify("blocked: waiting for the operator")).toBe("blocked");
    // The rest of the table still holds.
    expect(classify("quota: harness claude held")).toBe("quota");
    expect(classify("contract: ProducerResult is invalid")).toBe("contract");
    expect(classify("checkout: expected head not observed")).toBe("checkout");
    expect(classify("infra: A failed")).toBe("infra");
    expect(classify("blocked")).toBe("blocked");
    expect(classify("infra: blocked")).toBe("infra");
    expect(classify("infra: producer blocked")).toBe("infra");
    for (const kind of PROBLEM_KINDS) {
      expect(PROBLEM_KINDS).toContain(classify(`infra: ${kind}`));
    }
  });

  test("signatures are stable across ids, urls, numbers and dates", () => {
    expect(signature("infra: A failed at 12:01 on 2026-12-16 for sha abc1234")).toBe(
      signature("infra: A failed at 09:59 on 2026-12-17 for sha def9876"),
    );
    // The signature hides numbers on purpose (it groups); the canonical summary is what keeps rounds and slots
    // apart when a card-level problem is deduplicated.
    expect(signature("quota: harness A held (generation 1, round 1, slot A)")).toBe(
      signature("quota: harness A held (generation 1, round 2, slot A)"),
    );
  });
});
