---
name: patrol-gates
description: >
  Choose the lowest test that can fail and decide a change is done only
  after that command has run. Use when choosing among check, integration,
  e2e and smoke, enforcing a layering rule, or claiming a change is done.
metadata:
  author: patrolworks
  version: "2.0"
---

# Gates

A change is done when the command that can detect it has been run and its
output has been read. Report that output. A summary of a command you did not
run is not a result.

The command names are the repository contract in `patrol-repository`. `check`
does not need Docker. Nothing else in this skill renames it.

## Pick the lowest level

| Level | Proves | Run it when |
| --- | --- | --- |
| Unit, inside `check` | A pure rule, or a use case through the real envelope on an in-memory port | The rule or the use case changed |
| Fitness, inside `check` | A structural rule such as dependency direction or manifest consistency | The structure changed, or you added a rule |
| Integration | SQL, triggers, roles, migrations on the real database | SQL, a role, or a migration changed, as specified in `patrol-database` |
| E2E | One live journey against the built app | A journey or the server behind it changed |
| Smoke | The built container from an empty database through one write and one read back | Install, an adapter, or the container path changed |
| Live | A paid or external service behaves as the adapter assumes | Before a release that changed that adapter; run by whoever pays |

`check` includes a secret scan over the tracked files. A release is a commit
whose `check`, integration and smoke runs were read.

A test that needs a real database does not belong in `check`. A test that
can run on an in-memory port does not belong in integration.

A flaky test is a bug in the code or the test. Reproduce it in parallel and
fix the cause. Do not retry it until it passes.

## A fitness rule

Write it as `patrol-tests` describes. The rule is a pure function in
`packages/testing` from plain data to violation strings. The repository
produces no violations, and one fixture breaks the rule with a message that
names the break. A comment, a review note, or a paragraph does not enforce
the rule.

## Rules the family enforces

Do not restate the rule here. The skill that owns it is the source. The
test only calls the function. A rule applies when the repository has that
seam. Do not add the seam so the rule has something to check.

| Rule | Owned by |
| --- | --- |
| Kernel imports only relative files and zod | `patrol-module` |
| `domain`, `contracts` and `application` do not import `db` or a database driver | `patrol-module` |
| `contracts/` is safe in a browser | `patrol-module` |
| Another module is reached only through its public export, and only if `dependsOn` names it | `patrol-module` |
| `dependsOn`, `package.json` and module order agree | `patrol-module` |
| A foreign key targets the same module or a dependency | `patrol-database` |
| The host composes without each optional module | `patrol-module` |
| A domain module does not name its adapter vendor | `patrol-module` |
| A write does not publish `mcp` when the architecture says MCP is read-only | `patrol-operation` |
| A business table carries the tenant key | `patrol-database` |

A product word stays in that product's own skill. Do not copy it here.

## Line limit

A code file stays at or under 600 lines. The fitness test lists current
exceptions by path and sets a maximum for each. Those files may shrink and
may not grow. A new file gets no exception. Do not raise the number.

## Gotchas

- The assertion shape, the file place, and the fixture that must be able to fail are `patrol-tests`.
- Do not exclude a production file from a rule to make `check` green. Change the code, or add a named exception with the reason beside the test.
