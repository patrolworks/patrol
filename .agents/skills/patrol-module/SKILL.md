---
name: patrol-module
description: >
  Place code in one of the family's two layouts: vertical-slice modules, or
  ports and adapters in packages. Use when adding a module, a package or an
  adapter, moving code between layers, declaring a dependency, or deciding
  whether a change belongs in kernel, a package, an app, host, or a module.
metadata:
  author: patrolworks
  version: "2.0"
---

# Layout and boundaries

## Which layout

| The repository | Layout |
| --- | --- |
| Has business slices people name (notes, invoices), with tables and operations of their own | `modules/<id>`, below |
| Moves, transforms or serves one kind of data (a pipeline, a gateway, a bridge, a CLI) | Ports and adapters |

Both keep the same promises: pure rules do no I/O, a vendor is named only by
its adapter, dependencies go one way, and a fitness test fails when they do
not.

## Ports and adapters

```text
packages/kernel            pure rules and shared types: relative imports and zod only
packages/<concern>         a rule set or a port (an interface) the kernel is too small for
packages/<concern>-<vendor>  an adapter: the only code that imports that vendor
packages/config            typed environment, failing at startup
apps/<process>             composes ports with adapters, owns the process
packages/host              only when one composition is shared by several apps or by the tests
packages/testing           fitness rules and the suites that need the whole system
```

A store adapter is named for its engine (`store-postgres`). An adapter does
not import another adapter, and an app does not import another app; what two
need moves down to a package. The allowed imports of every package are
written as one table in a fitness test, and a package missing from the table
fails it. A port that has two implementations, or will, has a conformance
suite both run.

## Modules

The rest of this skill is the `modules/<id>` layout.

Follow the layout the repository already uses. Introducing `modules/<id>`
into a repository that does not have it is its own planned change, as
`patrol-repository` says.

Start with the existing owner of the behavior. Create a module when it has
a distinct responsibility and callers use it through a small interface.
Keep the existing shape when a local file can own the change. On the
manifest layout, register the new module on the host.

When creating a module in the manifest layout, follow
[references/new-module.md](references/new-module.md).

## Folders

```text
modules/<id>/src/
  domain/         pure rules, no I/O
  contracts/      zod schemas and operation descriptors, safe in a browser
  application/    use cases and port.ts
  db/             schema.ts, triggers.sql, the repository
  index.ts        the manifest
  testing.ts      an in-memory port, imported only by tests
```

A module has only the folders for the layers it has. A parser that owns no
tables still has no business tables. It contributes parsers to the module
that receives the file.

## Who may import what

Inside the module:

- `domain/`, `contracts/` and `application/` do not import `db/`, `drizzle-orm`, `postgres` or `pg`.
- `contracts/` does not import `node:`, `bun`, or `application/`. It may import `domain/` as `import type` only.
- A relative import does not leave `modules/<id>/src`.

Across packages, the only public entries are:

| Export | Who may import it |
| --- | --- |
| `@<scope>/<id>` | The host, and a module that declares the dependency, through the manifest |
| `@<scope>/<id>/contracts` | Anyone allowed to depend on the module, including a browser |
| `@<scope>/<id>/db` | The importer's `db/` or its manifest |
| `@<scope>/<id>/testing` | Tests |

Anything else is a private path. A module does not import its own package by
name. There is no shared `types.ts` hub.

`dependsOn` lists business modules only. Those ids are the `@<scope>/*`
dependencies in `package.json` other than `kernel`. Each dependency appears
earlier in the host's module order. The manifest list and `moduleOrder` are
the same sequence. `packages/testing` fails `check` when they disagree.

The kernel imports only relative files and `zod`. It does not import a
module, a database driver, or `node:` / `bun`.

## Direction

```text
kernel ← core ← other modules ← adapter modules
```

On the manifest layout, `core` owns tenancy, credentials, audit, idempotency
and the write envelope. Every other module is optional: the host still
composes when it, and anything that depends on it, is left out. A repository
without modules keeps pure rules in `kernel` and adapters in `host`.

Two modules that collaborate through the host do not depend on each other.
The process that connects them owns that flow. An adapter depends on the
domain module and sits downstream. The domain module does not name the
vendor. A new vendor is a new adapter, not a branch inside the domain.

A module reaches another only through that module's root export or
`/contracts`, and only when `dependsOn` names it. The thing it may call is
the other module's `api`, returned from `create`.

## The port

`application/port.ts` is how a use case reaches storage. Every member is
required. Each takes the scope `handle` first, so a call from another module
joins the caller's transaction. The repository in `db/` implements the port.
The use case does not import the repository.

## Manifest

`defineModule` checks the id (`^[a-z][a-z0-9-]*$`) and that every operation
id starts with `<id>.`. `contributes` may target only a module in
`dependsOn`. The host appends the manifest to its list. Composition refuses
a cycle, a duplicate id, or an undeclared reach.

The module `README.md` states the public interface, the operations, the
tables and the invariants. A term is defined in the contract document the
repository already uses. Two different things do not share a word. A file
stays within the line limit in `patrol-gates`.

## Gotchas

- Copying a helper into a second module creates a second owner. If both modules need it, it belongs to the dependency they already share, or to `kernel` when it is pure and has no I/O.
- An adapter folder is the only file that imports a vendor SDK.
