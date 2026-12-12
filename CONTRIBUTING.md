# Contributing

Bun 1.4.0 is required. From a clone:

```sh
bun run setup && bun run check
```

## A change

1. A test that fails first, then the smallest change that makes it pass.
2. `bun run check`; for a module change, that module's own gate too.
3. English in code, comments, identifiers, error messages and documents.
4. Never commit secrets, `patrol.yaml`, `.env` or generated state.
5. `CHANGELOG.md` in the module, when users notice the change.

## Where it goes

Contract, skills, design, deploy and the suite's documentation live here. A module's behavior lives in its own
repository; change the source here and sync the copy:

```sh
bun scripts/sync-module.ts <module> <clone>
```

Never edit the synced copies by hand. The `patrol.lock.json` revision and `sync-module.ts --check` are the proof that
the copies match.

## Review

Squash merge. One reviewable commit per concern. An ADR when a boundary changes. By contributing you agree to the
[Code of Conduct](CODE_OF_CONDUCT.md) and to license your work under
this repository's [MIT license](LICENSE).
