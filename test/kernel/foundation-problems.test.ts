import { expect, test } from "bun:test";
import {
  classify,
  group,
  isProblemKind,
  PROBLEM_KINDS,
  PROBLEM_REGISTRY,
  PROBLEM_SCHEMA,
  type ProblemRow,
  signature,
} from "../../packages/kernel/src/problems.ts";

test("signature drops ids, shas, numbers and dates", () => {
  const a = signature(
    "checkout is at 0a1b2c3d4e5f, expected 99887766aabb (e-1234abcd5678) at Nov 27th, 2026 5:01 AM",
  );
  const b = signature(
    "checkout is at ffffeeee1111, expected 222233334444 (e-aaaabbbbcccc) at Dec 1st, 2026 7:15 PM",
  );
  expect(a).toBe(b);
  expect(a).toContain("checkout is at");
});

test("classify maps reasons to the typed problem kinds", () => {
  expect(classify("quota: usage limit")).toBe("quota");
  expect(classify("invalid result (schema): x")).toBe("contract");
  expect(classify("checkout is at 1, expected 2")).toBe("checkout");
  expect(classify("no eligible candidate reached the bar")).toBe("ineligible");
  expect(classify("CI failed on the patch")).toBe("ci");
  expect(classify("runtime unavailable: down")).toBe("infra");
});

test("the registry is total over the problem kinds", () => {
  expect(PROBLEM_SCHEMA).toBe("patrol.problem.v1");
  expect(Object.keys(PROBLEM_REGISTRY).sort()).toEqual([...PROBLEM_KINDS].sort());
  for (const kind of PROBLEM_KINDS) {
    expect(isProblemKind(kind)).toBe(true);
    expect(typeof PROBLEM_REGISTRY[kind].description).toBe("string");
    expect(typeof PROBLEM_REGISTRY[kind].retryable).toBe("boolean");
  }
  expect(isProblemKind("unknown")).toBe(false);
});

test("group counts repetitions and keeps the newest example", () => {
  const rows: ProblemRow[] = [
    {
      card_id: "P-1",
      issue: "w#1",
      execution_id: "e-1",
      kind: "quota",
      signature: "q",
      summary: "first",
      at: 10,
    },
    {
      card_id: "P-2",
      issue: "w#2",
      execution_id: "e-2",
      kind: "quota",
      signature: "q",
      summary: "second",
      at: 20,
    },
    {
      card_id: "P-1",
      issue: "w#1",
      execution_id: null,
      kind: "ci",
      signature: "c",
      summary: "red",
      at: 15,
    },
  ];
  const out = group(rows);
  expect(out[0]).toEqual({
    kind: "quota",
    signature: "q",
    count: 2,
    issues: ["w#1", "w#2"],
    last: 20,
    example: "second",
  });
  expect(out[1]?.count).toBe(1);
});
