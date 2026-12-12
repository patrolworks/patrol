---
name: patrol-repository
description: >
  Set the repository contract for a patrol-family project: workspace roots,
  command names, the docs tree, AGENTS.md and English. Use when creating a
  repository, adding an app or package, renaming a script, writing AGENTS.md
  or CLAUDE.md, choosing ports, deciding where a document goes, or adopting
  the shared skills in a project.
metadata:
  author: patrolworks
  version: "2.0"
---

# Repository contract

Standardize the contract agents rely on. Leave the runtime alone: the
package manager, the framework, and the database engine the repository
already pins. A different engine is allowed only when an ADR records it.
`patrol-database` names the default.

Apply a seam this contract describes only where the repository already uses
that seam. Introducing a missing seam is its own change in the plans
directory the repository already uses, not a rewrite bundled into another
task.

## Roots

| Root | Holds | Does not hold |
| --- | --- | --- |
| `apps/<name>` | A process: HTTP API, MCP, worker, bridge, CLI | Business rules |
| `packages/kernel` | Pure rules and shared types, and `defineModule` / `defineOperation` when the repository already has them | I/O, a database, a module |
| `packages/config` | Typed environment loading | A business rule |
| `packages/host` | Composition, migrations, adapters | A rule that belongs to one slice |
| `packages/testing` | Fitness rules and the suites that need the whole host | Product code |
| `modules/<id>` | One business slice, when the repository has slices | Another slice's rules |

A repository with business slices uses `modules/<id>`. A service or a
pipeline with none uses ports and adapters in `packages/`. `patrol-module`
describes both, and the folder names inside each. Pick one when the
repository is created; changing it later is its own planned change.

## Commands

`check` is the gate for every change. It does not need Docker. Do not give
it a second name. CI runs it on every push and pull request, with the
pinned runtime and a frozen lockfile, and runs `test:integration` too where
the repository has one. The runner is the one the root `package.json` already uses.
When `check` already runs the build, leave that. Do not split the script in
passing.

Run the script that exists. Add a missing name only when the change is the
adoption of that script.

| Script | Does |
| --- | --- |
| `check` | Lint, typecheck, unit tests, fitness tests, secret scan |
| `build` | Compile what ships |
| `test:integration` | SQL on the real database |
| `test:e2e` | One browser or live journey |
| `smoke` | Built container, empty database, one write and one read back; required when the repository ships a container or a stack |
| `db:migration` | Generate the next migration |
| `db:migrate` | Apply pending migrations |
| `apple-container` or `container` | Local stack, when the repository has one: `up`, `down`, `logs`, `health`, `backup`, `restore`, `teardown` |

Call the verb the script implements. Do not invent an alias in passing.
`teardown` and `restore` of a prefix marked production need the owner's
authorization.

## Root files

`README.md`, `AGENTS.md`, `CLAUDE.md`. A product that ships also has
`CONTRIBUTING.md` and `CHANGELOG.md`.

`AGENTS.md` is the file every agent reads. Keep it short: a commands table,
where a change goes, the language rule, and the skills to load. Longer
procedure belongs in `CONTRIBUTING.md` or a skill.

`CONTRIBUTING.md` links the architecture map and shows the path from a clean
clone to the first `check`, including the runtime version and the install
command. That path stays usable with the documented local prerequisites.

`CLAUDE.md` contains only `@AGENTS.md`. An unrelated change does not rewrite
a longer file that already exists.

## Docs

Leave the repository's docs tree in place. An unrelated change does not
create a missing folder.

An ADR is `docs/adr/NNNN-kebab-title.md` with status, context, decision and
consequences, when the repository keeps ADRs. The code states the result.
The ADR states why. Change a decision by editing its record in the same
change as the code.

A plan stays in the plans directory the repository already uses.

## Language and tooling

Code, comments, identifiers and error text are English. A document stays in
the language of the tree it already belongs to. Do not translate that tree
as part of another change. User-facing text in a second language lives in a
catalog beside the code that owns the string, once that catalog exists.

Use the formatter, TypeScript, zod and package manager the root
`package.json` already pins. Do not upgrade them inside an unrelated change.

## New infrastructure

A new server process the product depends on (a second database, a queue, a
cache, an object store) is a planned change with an ADR, never part of
another task. The ADR states what it holds, what makes it durable, how it is
backed up or rebuilt, what the product does while it is down, and why the
database already there cannot do the job. Without those answers, use the
database already there.

## Ports and names

A stack that binds ports binds to `127.0.0.1`, has its own container prefix,
and takes ports from variables. Two stacks run side by side. Do not reuse a
port or a prefix another project already publishes. A host process whose ADR
records no stack does not gain one.

## Skills in a product repo

Repo guides go in `.agents/skills/<name>/SKILL.md`. That is the Agent Skills
directory. Prompts injected into a sandbox for one stage live in the path
the product already uses for those prompts. Do not put this contract there,
and do not put a sandbox prompt in `.agents/skills/`.

When adopting or updating the shared skills, follow the installation and
version recording procedure in the maintenance guide of the `patrol` repository. Verify discovery
from a clean checkout of the consuming repo.

## Gotchas

- A new package is a workspace entry, a `package.json` with `"type": "module"`, and a `tsconfig.json` that extends the root. The host's dependency list is updated in the same change as the code that imports it.
- Configuration is one typed module that reads the environment and fails on startup. Do not scatter `process.env` through the app.
- A vendor SDK is imported from the adapter that wraps it. The domain module does not name the vendor.
- Generated JSON Schema is rebuilt with the repository's schema command. Do not hand-edit the JSON.
