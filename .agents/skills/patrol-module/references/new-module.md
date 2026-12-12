# Create a module

Do this when the slice does not exist yet and the repository already uses
the manifest layout. Layer rules live in the skill body.

## Files

```text
modules/<id>/
  package.json
  tsconfig.json
  README.md
  src/domain/<id>.ts
  src/contracts/index.ts
  src/application/port.ts
  src/application/<use-case>.ts
  src/db/schema.ts
  src/db/triggers.sql
  src/db/repository.ts
  src/db/index.ts
  src/index.ts
  src/testing.ts
```

Skip `db/` only when the module owns no tables. Skip the web files when it
has no screens.

## package.json

Use the package manager and script spellings the repository already uses.
The exports and the dependency rule stay:

```json
{
  "name": "@<scope>/<id>",
  "version": "0.0.0",
  "private": true,
  "type": "module",
  "exports": {
    ".": "./src/index.ts",
    "./contracts": "./src/contracts/index.ts",
    "./db": "./src/db/index.ts",
    "./testing": "./src/testing.ts"
  },
  "dependencies": {
    "@<scope>/kernel": "workspace:*",
    "@<scope>/core": "workspace:*"
  }
}
```

`dependencies` lists `@<scope>/kernel`, each module in `dependsOn`, `zod`,
and `drizzle-orm` when the module has `db/`. `dependsOn` lists business
modules only. The fitness test compares `dependsOn` with the `@<scope>/*`
dependencies other than `kernel`.

`tsconfig.json` extends the root and includes `src/**/*`.

## Register it

| File | Edit |
| --- | --- |
| `packages/host/src/modules.ts` | Import the manifest and append it after everything it depends on |
| `packages/host/package.json` | Depend on `@<scope>/<id>` |
| `packages/testing/package.json` | Depend on it when an integration test imports its `/db` |
| `apps/shell` in the `patrol` repository | The area of the module, when it needs screens: the shell owns the interface, and a module is backend only |

Do not register routes or MCP tools. Descriptors already publish them.
Generate the migration as `patrol-database` describes.

## Manifest

`src/index.ts` calls `defineModule` with `id`, `dependsOn`, `operations` and
`create`. `create` receives `resources`, the dependency `modules`, and
`contributions`. It returns `api` (what other modules may call) and one
`bind` handler per descriptor.

`src/testing.ts` exports an in-memory value that satisfies `port.ts`, with
every member present.
