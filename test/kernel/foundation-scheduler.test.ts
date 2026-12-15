import { expect, test } from "bun:test";
import { type Pending, planDispatch } from "../../packages/kernel/src/foundation/scheduler.ts";

function pending(
  work: string,
  slot: string,
  harness: string,
  reviewer = false,
  order = 1,
): Pending {
  return { card_id: work, order, reviewer, slot, harness };
}

test("a harness out of quota is skipped", () => {
  const chosen = planDispatch(
    [pending("w", "A", "codex"), pending("w", "B", "pi")],
    {},
    { codex: 1, pi: 1 },
    4,
    0,
    new Set(["codex"]),
  );
  expect(chosen.map((item) => item.slot)).toEqual(["B"]);
});

test("without a quota block both start", () => {
  const chosen = planDispatch(
    [pending("w", "A", "codex"), pending("w", "B", "pi")],
    {},
    { codex: 1, pi: 1 },
    4,
    0,
  );
  expect(chosen.map((item) => item.slot)).toEqual(["A", "B"]);
});

test("dispatch respects the per-harness limit, maxActive and active count", () => {
  const items = [
    pending("b", "A", "claude"),
    pending("a", "B", "claude"),
    pending("a", "A", "claude"),
    pending("a", "C", "codex"),
  ];
  expect(
    planDispatch(items, { claude: 1 }, { claude: 2, codex: 1 }, 3, 1).map((item) => [
      item.card_id,
      item.slot,
      item.harness,
    ]),
  ).toEqual([
    ["a", "A", "claude"],
    ["a", "C", "codex"],
  ]);
});

test("pending work is ordered and ties break deterministically", () => {
  const chosen = planDispatch(
    [
      pending("b", "A", "codex", true),
      pending("b", "A", "codex", false),
      pending("a", "B", "codex"),
    ],
    {},
    { codex: 5 },
    10,
    0,
  );
  expect(chosen.map((item) => [item.card_id, item.slot, item.reviewer])).toEqual([
    ["a", "B", false],
    ["b", "A", false],
    ["b", "A", true],
  ]);
});
