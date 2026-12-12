# Deploy

Nothing is installed without a request: an operator runs `deploy.sh setup` for a guided install or `deploy.sh install`
for one module, or triggers a module deploy from the shell or the issue tracker. Automated deploys write requests
under `<state_dir>/deploy/requests` and return results under `<state_dir>/deploy/results` to the requesting
repository.

```
request ──► <state_dir>/deploy/requests ──► deploy service ──► repository command
  ▲                                                                   │
  └──────────── result comment ◄────── <state_dir>/deploy/results ◄───┘
```

A running backend module does not execute `deploy/` code directly or restart itself during an upgrade.

## Installation order and architecture

1. **Shared PostgreSQL 17:** the deploy ensures the shared Postgres container (`patrol-postgres`, published on
   `127.0.0.1:<postgres.port>` — `5432` by default — while keeping port `5432` inside the container) is running, and
   provisions the shell's `patrol` database, storing `PATROL_SHELL_DATABASE_URL` in
   `~/.config/patrol/shell-secrets.env` (`0600`). If the host port is already bound by another process, `install`
   fails early, before touching containers.
2. **Base shell (`patrol`):** the deploy clones `patrol` at the pinned commit, installs dependencies, runs
   `bun run check`, builds the web bundle (`bun run --cwd apps/shell build`), points `~/.patrol/current/patrol` at it,
   generates `~/.config/patrol/shell.yaml` (`0600`), and installs the user service units.
3. **Mirrors:** `install` creates `<state_dir>/mirrors` (`0700`). The module that publishes code writes bare mirrors
   there, one per configured repository; the module that reads code reads them. The deploy never writes a mirror.
4. **Optional modules:** any module listed after `patrol` on `deploy.sh install [<module>...]` is installed
   independently in registry order, and `deploy.sh setup` installs every module named under `modules` in
   `patrol.yaml`; a module configured there but not installed is an error that names it. Each module declares its
   lifecycle, services, database, secrets, offers and uses in `patrol.module.json`
   ([module contract](../contract/module/README.md)). The deploy checks its port against the base and the other
   modules, provisions its database when it asks for one, generates its credentials, pairs its integrations and
   writes its `<id>.yaml` through its own `configure`, runs its `install`, waits for its health, records it under
   `~/.patrol/installed/`, and regenerates `shell.yaml` before restarting the shell unit.

## Configuration and secrets

All configuration and secrets live under `~/.config/patrol/`, outside the versioned checkouts under
`~/.patrol/releases/`. One file is yours; the deploy writes every other one.

| Path | Mode | Written by | Contents |
| --- | --- | --- | --- |
| `~/.config/patrol/patrol.yaml` | `0600` | the operator, or `deploy.sh setup` | the one configuration: `instance`, `state_dir`, `postgres`, `shell`, `github`, `deploy`, `repositories`, `modules` ([config contract](../contract/config/README.md)) |
| `~/.config/patrol/secrets.env` | `0600` | the operator, or `deploy.sh setup` | the GitHub App: `PATROL_APP_ID`, `PATROL_APP_KEY_FILE`, `PATROL_APP_INSTALLATION`; absent in a public installation, which reads the public repositories anonymously ([install](install.md#a-public-installation)) |
| `~/.config/patrol/shell.yaml` | `0600` | the deploy | the shell's listener (`host`, `port`, `trusted_hosts`) and the URL of each installed module |
| `~/.config/patrol/<id>.yaml` | `0600` | the module's `lifecycle.configure` | that module's settings, derived from `patrol.yaml` |
| `~/.config/patrol/shell-secrets.env` | `0600` | the deploy | `PATROL_SHELL_DATABASE_URL` and the paired `PATROL_SHELL_<ID>_<ROLE>_TOKEN` entries |
| `~/.config/patrol/<id>-secrets.env` | `0600` | the deploy | `PATROL_<ID>_DATABASE_URL`, the module's own credentials, and the tokens of the integrations it uses |

`patrol.yaml` is the only file the operator writes, and the deploy validates only its common part: `modules.<id>` is
passed unread to that module, which refuses an unknown key by name. A section of a module that is not installed is an
installation error.

### A public installation

An installation whose repositories are public needs no GitHub App and no `secrets.env`: nothing the deploy does to
install itself writes to GitHub. The reads are anonymous — the mirror clone, the fetch of a pinned release, and the
three questions the gate asks about each commit (the pull request it came from, who merged it, and the checks that ran
on it). `deploy.sh setup --check` says so in one line rather than reporting an App that is missing:

```
  no GitHub App: the public repositories are read anonymously; a card or a private repository needs one
ok github-app
```

What that costs: the gate reads GitHub with the anonymous API rate limit instead of the installation's own, and a
private repository cannot be read at all — the clone names it as one that needs the App, instead of failing as a 404.
Anything that writes to GitHub is a module's own business and needs the App.

To add one later, write `PATROL_APP_ID`, `PATROL_APP_KEY_FILE` and `PATROL_APP_INSTALLATION` into
`~/.config/patrol/secrets.env` (mode `0600`), or answer them from `deploy.sh setup`, and run `deploy.sh install`. Half
of the three keys is refused by name (`the GitHub App is incomplete (missing: ...)`) and never guessed at: an
installation is public, or it has the App, and there is nothing in between.

The deploy never writes a module's `<id>.yaml` itself. It builds a `ConfigureInput` — the instance, the state
directory, the mirrors folder, the GitHub owner, the repositories, that module's settings, the installed modules and
their integrations — passes it on stdin to `lifecycle.configure`, and writes what the command prints, atomically and
`0600`, under the line `# generated by the Patrol deploy from patrol.yaml; do not edit`. A `configure` is pure: no
clock, no network, no randomness, so the same `patrol.yaml` gives the same bytes and a second install changes
nothing. A module that refuses a key exits non-zero and names it, and the deploy prints that line.

## Pairing

`offers` and `uses` in `patrol.module.json` name the integrations. The deploy pairs each `uses` with the installed
module that offers the same name, and writes the token to `PATROL_<CONSUMER>_<secret>` in the consumer's
`<id>-secrets.env`:

- **`static`:** the value of the provider's own `credential` is copied.
- **`scoped`:** the provider's `lifecycle.grant` runs with a `GrantInput` on stdin — the consumer, the instance, the
  repositories, the role — and prints one line, the token. It creates the scopes it needs and revokes the previous
  grant of the same consumer and instance, so a second run leaves one credential.

A token never travels in an argument or in a log, and every write is atomic and `0600`. After pairing, the consumer's
`configure` runs again and its units restart. A `uses` with no installed provider switches that integration off and
stays out of the `ConfigureInput`; two installed modules offering one name is an installation error. If the list of
repositories changes, the next `install` or `deploy` regenerates the scoped grants. `rotate <provider>` pairs every
consumer again; `remove <provider>` deletes the key, reconfigures and restarts them.

## Versions

`install` clones the commit that `modules.json` pins under `release.modules.<id>.sha` — for the three backends and for
`patrol` itself — and refuses a module with no pin. `PATROL_INSTALL_HEAD=1` installs the head of `main` instead, for
development only. `deploy` still moves one module to an explicit SHA, and `deploy.sh release-lock` writes the SHAs of
the installed modules into `modules.json`, for the pull request of a release. Tools that come from outside the family
stay pinned in each module's own lock file and are installed by that module's `lifecycle.setup`.

## Commands (`deploy.sh`)

Run deploy commands through `deploy/deploy.sh`, which enforces a minimal `env -i` environment. The installation's
`~/.config/patrol/secrets.env`, when it exists, is loaded with mode `0600` and owned by the current user, for `install`,
`deploy`, `run-pending` and `setup` alike; an installation that has none is public, and its reads are anonymous:

| Command | Purpose |
| --- | --- |
| `deploy.sh setup [--check]` | the guided, resumable installation ([install](install.md)); `--check` verifies all seven steps without asking or changing anything, lists what is missing, and exits `1` on a blocking item |
| `deploy.sh doctor` | one line per verification of the installed modules and of the shell — `ok` or `FAIL` with the reason — and exit `1` if one failed |
| `deploy.sh install [<module>...]` | install PostgreSQL 17 and the `patrol` shell, plus any requested optional modules |
| `deploy.sh status` | report `postgres` (state and host port `127.0.0.1:<port>`), `shell`, and installed modules with SHA, unit state (`running` / `stopped`), the manifest's `health.ready` readiness (`healthy` / `unhealthy`), `previous` SHA, and drain state |
| `deploy.sh rollback <module>` | roll `<module>` back to its previous release; `patrol` restarts the shell unit and leaves the database untouched, while optional modules drain, back up, roll back, and verify |
| `deploy.sh remove <module> [--purge --confirm]` | stop and remove an installed optional module, unlink its shell tokens, unpair its consumers, and keep its database and secrets unless `--purge --confirm` runs `lifecycle.purge` and removes them |
| `deploy.sh rotate <module>` | rotate the declared credentials of a module on both `<id>-secrets.env` and `shell-secrets.env`, upgrade and verify the module, pair every consumer again with the new value, and restart the shell |
| `deploy.sh release-lock` | write the SHAs of the installed modules into `release.modules` of `modules.json` |
| `deploy.sh boot` | bring up the shared Postgres container and start services for all installed modules |
| `deploy.sh run-pending` | process queued deploy requests once and resume interrupted module deploys |
| `deploy.sh deploy` | run an automated module deploy for `PATROL_REPO`, `PATROL_SHA`, and optional `PATROL_CONFIRM=1` |
| `deploy.sh db provision <module>` | create a module's role and database and write `PATROL_<ID>_DATABASE_URL` to its secrets file |
| `deploy.sh db backup <module>` | write a `pg_dump` archive under `~/.patrol/backups` |
| `deploy.sh db restore <module> <dump>` | restore an archive from `~/.patrol/backups` into the module's database |
| `deploy.sh db test [up\|down]` | start or remove the disposable PG17 test container (`patrol-db-test`) |

The `deploy.sh db` commands accept `--runtime auto|apple|docker` to select the container runtime explicitly.

## Remove an installation

The installation is removed by name, one resource at a time, in this order: its units, then the containers, the
volumes, the network, and the folders. There is no `prune` and no command that sweeps by pattern: a name the engine or
the manager did not list is never removed, and a resource without the installation's label is refused rather than
adopted.

1. **Units.** `systemctl --user stop` and `disable` each unit of the installation (or the deploy's foreground supervisor
   stops it), and confirm each is inactive.
2. **Containers.** Stop and remove the ones the installation's prefix names — `<namespace->postgres`, the module
   containers, `patrol-db-test` — and nothing else.
3. **Volumes.** Remove `<namespace->postgres` and the modules' volumes only after the containers that mount them are
   gone.
4. **Network.** Remove `<namespace>` (or `patrol`) after the last container of it is gone.
5. **Folders.** `~/.patrol`, `~/.config/patrol`, the units' files and any temporary home of a run; the backups under
   `~/.patrol/backups` are the operator's to keep — move them before the last step.

Nothing here is automatic: a name that is not the installation's is somebody else's, and the deploy never removes a
resource it cannot prove it owns.

## Shell users

Users are stored in the `patrol` PostgreSQL database; there is no self-signup or web password reset. `deploy.sh setup`
creates the first one if the shell has none, and the shell's own CLI asks for the password on the terminal, so it
never passes through the deploy. Manage users from the installed shell checkout with `apps/shell/src/cli.ts`:

```sh
bun ~/.patrol/current/patrol/apps/shell/src/cli.ts user add <username> <viewer|operator>
bun ~/.patrol/current/patrol/apps/shell/src/cli.ts user passwd <username>
bun ~/.patrol/current/patrol/apps/shell/src/cli.ts user disable <username>
bun ~/.patrol/current/patrol/apps/shell/src/cli.ts user enable <username>
bun ~/.patrol/current/patrol/apps/shell/src/cli.ts user list
```

The CLI reads `~/.config/patrol/shell-secrets.env` for `PATROL_SHELL_DATABASE_URL`. Passwords are read interactively
from the TTY without echo (or from stdin when non-interactive) and are never passed as command arguments. Changing a
password or disabling an account revokes its open sessions immediately. `deploy.sh doctor` logs in as a user of its
own, created for the run and deleted afterwards, which proves authentication end to end without touching a real
account.

## Service units and filesystem layout

| Path | What |
| --- | --- |
| `~/.patrol/current/<module>` | symlink to the active release checkout |
| `~/.patrol/installed/<module>.json` | active `sha`, `previous` SHA, module `url`, and optional `attention` flag |
| `~/.patrol/releases/<module>/<sha>` | prepared release checkouts |
| `~/.patrol/git/<module>.git` | bare git mirrors |
| `~/.patrol/backups`, `~/.patrol/logs` | database dumps and service logs |
| `<state_dir>/mirrors` | bare repository mirrors, written by the module that publishes code (`0700`) |
| `<state_dir>/deploy/requests`, `<state_dir>/deploy/results` | the queue of automated deploys |

Base units run without `sudo` under user launchd (`com.patrol.shell`, `com.patrol.deploy`, `com.patrol.boot`) or
systemd user units (`patrol-shell.service`, `patrol-deploy.timer`, `patrol-boot.service`), using an isolated
`/usr/bin/env -i` environment (`HOME` and `PATH` only) and `UMask 0077`:

- `shell`: runs `bun ~/.patrol/current/patrol/apps/shell/src/main.ts` continuously (`RunAtLoad` / `KeepAlive`),
  logging to `~/.patrol/logs/com.patrol.shell.log`.
- `deploy`: runs `deploy/main.ts run-pending` every 60 seconds.
- `boot`: runs `deploy/main.ts boot` at login to bring back Postgres and installed modules.

Where no user service manager is available — the continuous integration runner — `PATROL_SERVICE_MANAGER=foreground`
in the environment, or in `secrets.env`, runs each unit as a supervised process of the deploy itself, logging to
`<state_dir>/logs/<unit>.log`. It is the only value that variable accepts.

## Reverse proxy and login throttling

By default, the shell listens only on `127.0.0.1:3210`, sets `Secure` cookies, and accepts requests only for hosts
listed in `shell.trusted_hosts` of `patrol.yaml`, which the deploy copies into `shell.yaml` and always extends with
`127.0.0.1`. Expose it to operators
over HTTPS through a local reverse proxy (for example Tailscale Serve or Caddy on loopback) and add the proxy
hostname to `shell.trusted_hosts`.

Login throttling blocks `(username, peer IP)` for 15 minutes after 5 failed login attempts. The shell intentionally
uses the socket peer IP and does not trust `X-Forwarded-For`; behind a loopback reverse proxy, all requests arrive
from `127.0.0.1`, so 5 failed attempts for a username lock that username for 15 minutes regardless of client source
IP. This is an accepted trade-off for private Patrol 1.0 installations.

## Automated module deploy steps

For each request run by `deploy.sh deploy`:

1. Verify `asked.sha` is an ancestor of the repository's `main` branch and check whether it is already installed.
2. Verify every commit since the installed SHA came from a pull request merged by an operator with all
   `required_checks` green (`patrol.yaml`).
3. Inspect risk triggers (`deploy/`, database migrations, sandbox images/policies, or in-progress card
   profiles/rubrics) and return exit code `3` if confirmation is needed without `PATROL_CONFIRM=1`.
4. Clone `~/.patrol/releases/<module>/<sha>`, check the `modules.json` contract matrix, validate
   `patrol.module.json`, run `bun install --frozen-lockfile`, start `patrol-db-test` to pass
   `PATROL_TEST_POSTGRES_URL` to `bun run check` (always tearing it down afterwards), and run
   `bun run --cwd apps/shell build` for `patrol`.
5. Drain the module, wait until idle, back up via its lifecycle command, pair its integrations, upgrade and repoint
   `~/.patrol/current/<module>`, and verify. On failure, revert to the previous release, verify again, and un-drain;
   if un-drain fails, mark `attention: drained` in `~/.patrol/installed/<module>.json`.

## Command contract

The command of a deploy request comes from `patrol.yaml`, never from the request. For the repositories of the Patrol
family it is this deploy's own `deploy.sh deploy`; a repository with no command answers
`no deploy is configured for <owner/repo>`. The operators and the checks that must be green come from
`deploy` for the family's own repositories and from `repositories.<owner/repo>` for every other one:

```yaml
deploy:
  operators: [operator-github-login]
  required_checks: [check-name]
repositories:
  owner/repo:
    operators: [operator-github-login]
    required_checks: [check-name]
```

The executor runs one request at a time with a minimal environment and:

| Variable | Value |
| --- | --- |
| `PATROL_REPO` | `owner/repo` |
| `PATROL_SHA` | merge commit of the card's pull request |
| `PATROL_CARD` | `P-<n>` |
| `PATROL_CONFIRM` | `1` with `/deploy confirm`, otherwise empty |

| Exit | Meaning |
| --- | --- |
| `0` | installed (or already installed) |
| `3` | nothing done: needs `/deploy confirm` |
| other | failed |

The tail of stdout (up to 4000 characters, after redaction) is returned on the card. **Do not print secrets in deploy
scripts.** An executor interrupted mid-run marks the request interrupted and resumes recovery on the next
`run-pending` pass.

## Test coverage notes

In the test suite, `deploy/` exercises real `git` clones, mirrors, filesystems, and `deploy.sh` env-isolation while
mocking `bun`, the service managers, and container engines; database migrations, auth, throttling, the doctor's
verification user, and the proxy run against a real PostgreSQL 17 server when `PATROL_TEST_POSTGRES_URL` is set.
