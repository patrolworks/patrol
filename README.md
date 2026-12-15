# Patrol

Patrol is the independent orchestrator core for development cards. A card moves through a declarative workflow
(for example `Spec -> Plan -> Build`) with candidate agents, blind review scored against a rubric, deterministic
selection and a human merge. Extensions are optional: OmniPatrol adds the OpenShell sandbox runtime, TracePatrol
adds telemetry and memory, and ContextPatrol adds repository context and code intelligence.

The current build implements the first core slice: versioned contracts, strict YAML configuration, the pure
workflow/scoring/selection kernel, a SQLite store, the Agent Plugins 1.0 loader with the product workflow plugin,
deterministic in-process fake harnesses, the engine and the `patrol` CLI. The fake vertical runs one card through
the Spec phase with a single fake candidate, a blind fake review and a persisted decision.

## Quick start

Requirements: Bun `>= 1.4.0`. The repository has no runtime dependencies beyond Bun.

```sh
bun install
bun run check
bun run lint:md
bun scripts/ci/check-machine-paths.ts .
```

The CLI is exposed as the `patrol` bin in `package.json` (`apps/cli/src/main.ts`) and can also be run with
`bun run patrol -- <command>`. State lives in `<state>/patrol.db`; `--state <dir>` defaults to `$PATROL_STATE` or
`.patrol`.

Demo of the fake Spec vertical against the fixture config, rubric and plugin:

```sh
S="$(mktemp -d)"
bun run patrol -- add --state "$S" --repo acme/web --title "Add health endpoint" \
  --description "Add a deterministic health endpoint and cover it with a test." --key C-1
bun run patrol -- board --state "$S"
bun run patrol -- start C-1 --state "$S" --config test/fixtures/r1.5/patrol.yaml --plugins plugins
bun run patrol -- show C-1 --state "$S"
bun run patrol -- status C-1 --state "$S"
bun run patrol -- start C-1 --state "$S" --config test/fixtures/r1.5/patrol.yaml --plugins plugins
bun run patrol -- add --state "$S" --repo acme/web --title "Second card" --key C-2
bun run patrol -- stop C-2 --state "$S"
```

`start` is idempotent for a card that already has a persisted decision. `stop` moves a non-terminal card to
`blocked`/`stopped` while preserving artifacts and selections, and refuses `done`, `stopped` and `discarded` cards.
The vertical is fail-closed: strict config/rubric validation, plugin/persona resolution and `enabled_through: Spec`
(any config asking for Plan or Build is refused) run before the card changes state. Reviewer results are checked
by the kernel and selection persists the winner, reason and digests.

Commands: `add`, `board`, `show`, `start`, `status`, `stop`, `help`, `version`. Common flags: `--state`, `--config`,
`--plugins` (repeatable; a plugin root or a directory containing plugins), `--repo`, `--title`, `--description`,
`--workflow`, `--key`, `--json`. Exit codes: `0` success, `1` runtime/validation error, `2` usage error.

In this build only the Spec phase runs with one candidate and in-process fakes: the fixture config uses candidate
harness `fake` and reviewer harness `http` (the in-process fake reviewer), with `enabled_through: Spec`. Plan and
Build, real harness adapters, multiple candidates and remote forge/UI surfaces are not part of this slice.

## Documentation

- [AGENTS.md](AGENTS.md) - how a change is made in this repository: cards, review, integration and security.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - implemented modules, boundaries and extension ports.
- [docs/SECURITY.md](docs/SECURITY.md) - trust boundaries, credentials and secret handling.
- [docs/PLUGINS.md](docs/PLUGINS.md) - plugin format, personas and the themes they share.

## License

MIT.
