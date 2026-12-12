import { expect, test } from "bun:test";
import { join } from "node:path";

type Attribute = { key: string; value: Record<string, unknown> };
type Fixture = { signal: string; body: Record<string, unknown>; recall?: Recall };
type Recall = {
  request: { scope: string; query: string; tags: string[]; maxTokens: number };
  response: { memories: { documentId: string; occurredAt: string; proofCount: number; score: number }[] };
};

const DIR = join(import.meta.dir, "fixtures");
const fixtures = new Map<string, Fixture>();
for (const name of new Bun.Glob("*.json").scanSync(DIR)) fixtures.set(name, await Bun.file(join(DIR, name)).json());

const SESSION = "example-host-t5x2k1/P-7";
/** One `/improve` run is not a card: its own sequence, and no `patrol.card`. */
const IMPROVE = "agent-improve.json";
const IMPROVE_SESSION = "example-host-t5x2k1/I-1";
const SCOPE = "patrol-acme_calc";
const PRODUCER = ["patrol.instance", "patrol.issue", "patrol.card", "patrol.stage", "patrol.attempt", "patrol.slot"];

function attributes(body: unknown, key: string): Attribute[] {
  const found: Attribute[] = [];
  const walk = (node: unknown) => {
    if (Array.isArray(node)) node.forEach(walk);
    else if (node && typeof node === "object") {
      const { key: k, value } = node as Attribute;
      if (k === key && value) found.push(node as Attribute);
      Object.values(node).forEach(walk);
    }
  };
  walk(body);
  return found;
}
const text = (a: Attribute) => a.value.stringValue;

test("every fixture tells one story: one session and one scope", () => {
  for (const [name, fixture] of fixtures) {
    const session = name === IMPROVE ? IMPROVE_SESSION : SESSION;
    for (const a of attributes(fixture.body, "gen_ai.conversation.id"))
      expect([name, text(a)]).toEqual([name, session]);
    for (const a of attributes(fixture.body, "service.namespace")) expect([name, text(a)]).toEqual([name, SCOPE]);
  }
});

test("agent fixtures carry every producer correlation attribute", () => {
  for (const [name, fixture] of fixtures) {
    if (!name.startsWith("agent-")) continue;
    const expected = name === IMPROVE ? PRODUCER.filter((key) => key !== "patrol.card") : PRODUCER;
    for (const key of expected) expect([name, key, attributes(fixture.body, key).length]).toEqual([name, key, 1]);
    expect(text(attributes(fixture.body, "patrol.issue")[0] as Attribute)).toBe("acme/calc#7");
    if (name === IMPROVE) {
      expect(attributes(fixture.body, "patrol.card")).toEqual([]);
      expect(text(attributes(fixture.body, "patrol.stage")[0] as Attribute)).toBe("improve");
    }
  }
});

test("the recall example follows the contract order", () => {
  const recall = fixtures.get("memory.json")?.recall as Recall;
  expect(recall.request.scope).toBe(SCOPE);
  const items = recall.response.memories;
  const sorted = [...items].sort(
    (a, b) =>
      b.proofCount - a.proofCount ||
      b.occurredAt.localeCompare(a.occurredAt) ||
      b.score - a.score ||
      a.documentId.localeCompare(b.documentId),
  );
  expect(items.map((m) => m.documentId)).toEqual(sorted.map((m) => m.documentId));
  expect(items.length).toBeGreaterThan(1);
});
