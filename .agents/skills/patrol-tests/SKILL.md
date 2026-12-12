---
name: patrol-tests
description: >
  Write a test for a patrol-family project: a sentence for the name, the
  assertion on the outcome, and a fake only at the boundary. Use when adding
  or editing a unit, fitness, integration, or end-to-end test.
metadata:
  author: patrolworks
  version: "2.0"
---

# Writing a test

`patrol-gates` chooses the level and says when the change is done. This
skill is how the test is written. Use the runner the repository already
pins. Do not add a second runner. Match the spelling that runner already
uses, `test` or `it`.

## First see it fail

Write the test, run it, and read the failure before writing the code it
asks for. A fix starts with a test that reproduces the report. A test that
passed the first time has not shown it can fail.

## Place

| Kind | File | Runs in `check` |
| --- | --- | --- |
| A pure rule or one use case | `<file>.test.ts` beside the file it exercises | Yes |
| A fitness rule | `packages/testing`, next to the rules it calls | Yes |
| SQL, a trigger, a role, a migration | the repository's integration suite | No |
| One journey in the browser | `e2e/<journey>.spec.ts` where the repository already keeps journeys | No |
| A paid or live service | `*.live.test.ts`, gated by an env flag | No |

A live test never becomes part of `check`. A test that opens a database,
a container, or the network does not sit beside a pure function.

## Name

The name is the behavior, as a sentence a reviewer can read when it fails.

```ts
test("a blank name is refused", () => {
  expect(() => requireName("")).toThrow(InvalidNameError);
});
```

`describe` names the noun the sentences share (`"item name"`).
One situation is one test. Several `expect` calls belong together only when
they are the same situation seen from two sides. A second situation is a
second test.

## Assert the outcome

Compare the value the caller receives.

- `toEqual` for a result, including `toEqual([])` for a rule that finds nothing.
- `toThrow(SpecificError)` for a refusal. A bare `toThrow()` also passes on a typo.
- `toBe` for one scalar, a status, or an id.

A failing fitness fixture asserts the violation text, so a different bug
cannot satisfy it. `not.toEqual([])` and a length without the message pass
when any unrelated violation appears.

Assert a call count only when the contract is the count. Idempotency is one
of those: the second call sends nothing new, and the test shows the body of
the first. Do not assert that an internal helper was called.

A secret planted in the input must be absent from the output, the log, and
the request body. Compare against the secret value.

## Fake only the boundary

| Boundary | Fake |
| --- | --- |
| The module port | An object that implements every method, in memory |
| HTTP | `fetchImpl` passed into the client. Record the URL and the body |
| The clock, when the result depends on it | A function that returns a fixed instant |
| SQL | No fake. That test is an integration test on the real engine |

Do not replace the function under test. Do not stub a function in the same
module to force a branch. Drive the branch with input.

Build the situation in a helper named after it. The helper returns the ids
the assertion needs. It does not hide the assertion.

## Fitness

The rule is a pure function from plain data to violation strings. The test
file has two groups:

1. The repository as it is produces `[]`.
2. A fixture of one or two source files breaks the rule and the message names what broke.

The fixture path has to match the locator the rule uses. A path the locator
ignores is a test that cannot fail. Pass `{ path, source }`. Do not invent
another shape.

`test.each` is for the same assertion over a list the production code already
owns, such as composing the host once without each optional module. Do not
wrap a one-off case in a table.

## A contract between two repositories

When Patrol modules integrate, the `patrol` repository owns the shared contract document,
version, and example payloads. Each module keeps a pinned copy synchronized
by a script. The producer suite compares the shape it sends (names and keys,
not values) with the examples. The receiver suite accepts every example.
Before a release that changes the contract, run the real producer against
the real service on a throwaway install.

## Integration and the browser

An integration test creates its own scope, runs the migration or the
statement, and removes that scope. It does not depend on the order of other
tests or on rows a previous test left behind. Amounts and instants follow
`patrol-database`. The test supplies the instant. It does not call `Date.now()`.

An end-to-end test is one sentence a person can perform: open the page, do
the thing, see the result. It uses the built app and a fresh account. It
does not screenshot the whole page and compare pixels.

## Gotchas

- A test that passes on the first run and fails in parallel has an order or a shared clock. Fix the shared state. Do not add a retry.
- Skip a live test when its env flag is absent. Do not skip a unit test to keep `check` green.
- When the repository freezes a public catalog, update that list in the same change as the behavior. A new entry that is not in the list fails on purpose.
- Do not snapshot a whole payload that includes ids or times you did not fix. Assert the fields the contract names.
