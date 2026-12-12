# `patrol.yaml`

The one configuration file an operator writes: `~/.config/patrol/patrol.yaml`. The schema is
[patrol.schema.json](patrol.schema.json) and [config.ts](config.ts) checks it (`parsePatrolConfig`). An unknown key is
an error that names its path. [example.yaml](example.yaml) is valid; [invalid.example.yaml](invalid.example.yaml) is
not, for tests.

| Key                           | Meaning                                                                                                        |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `version`                     | `1`                                                                                                            |
| `instance`                    | The name of this installation (`^[a-z][a-z0-9-]{1,30}$`); it stamps databases and sessions                     |
| `namespace`                   | Optional isolated resource prefix; omission preserves existing resource names                                  |
| `module_ports`                | Explicit `listen` and named `endpoints` host ports, indexed by module id                                       |
| `state_dir`                   | Optional, default `~/.patrol`: releases, logs and `mirrors/`                                                   |
| `postgres.port`, `shell.port` | Optional, default `5432` and `3210`; explicit for a namespace                                                  |
| `shell.trusted_hosts`         | Optional host names the shell accepts behind a reverse proxy                                                   |
| `github`                      | `owner` of the GitHub App, optional `app_login`, optional `project` (`number`, `stage_field` default `Status`) |
| `deploy`                      | `operators` and `required_checks` for updates of the Patrol's own modules                                      |
| `repositories`                | The repositories the agents work on, each declared once with `operators` and `required_checks`                 |
| `modules.<id>`                | The settings of one module; the deploy does not read them and passes them to the module's `configure`          |

Secrets are not in this file. The operator writes only the external ones in `~/.config/patrol/secrets.env`
(`PATROL_APP_ID`, `PATROL_APP_KEY_FILE`, `PATROL_APP_INSTALLATION`, and each module's `external` secrets); the deploy
generates and pairs every other one.

## What the modules receive

The deploy never writes a module's `<id>.yaml` by itself. It runs the module's `lifecycle.configure` with a
`ConfigureInput` on stdin and writes what the command prints, under the line `GENERATED_HEADER`. The other documents
the deploy and a module exchange are here too:

| Type             | Direction                                                         | Example                                                          |
| ---------------- | ----------------------------------------------------------------- | ---------------------------------------------------------------- |
| `ConfigureInput` | deploy → `lifecycle.configure` (stdin)                            | [fixtures/omnipatrol.input.json](fixtures/omnipatrol.input.json) |
| `GrantInput`     | deploy → `lifecycle.grant` (stdin); stdout is one line, the token | [fixtures/grant.input.json](fixtures/grant.input.json)           |
| `PendingItem`    | `lifecycle.pending` → deploy, one JSON per line                   | [fixtures/pending.jsonl](fixtures/pending.jsonl)                 |

`ConfigureInput.mirrors` is a directory the deploy creates: the module that publishes code writes bare mirrors there
(`<owner>__<repo>.git`, `HEAD` on the default branch) and the module that reads code reads them.
`ConfigureInput.integrations` holds only the `uses` of the module whose provider is installed, with resolved URLs and
the name of the variable holding the token.

With `namespace`, `postgres.port`, `postgres.test_port`, `shell.port`, and each selected module's `module_ports.<id>.listen`
and port-bearing endpoints must be explicit, distinct, different from default ports, and available. `postgres.test_port`
defaults to `55432` without a namespace. The deploy passes `PATROL_NAMESPACE`, `PATROL_LISTEN_PORT`, and
`PATROL_ENDPOINT_<NAME>` through the environment; it does not add keys to `ConfigureInput`. Ports of an existing
installation are recorded by key and namespace. Changing one requires removing and installing the namespace again,
or restoring the recorded value.

Each module keeps a vector test: `fixtures/<id>.input.json` in, its own expected `<id>.yaml` out, byte for byte.

## Version

[version](version) states the contract version (`1.1`).
