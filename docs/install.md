# Install Patrol

One configuration file and one guided command. `deploy.sh setup` asks what only a person knows, installs the shared
PostgreSQL, the shell and the backends you chose, and ends with the doctor. Every step skips what is done, so
rerunning resumes. Commands are in [deploy.md](deploy.md); the pieces fit in [architecture.md](architecture.md).

## Requirements

| Need | macOS | Linux |
| --- | --- | --- |
| [Bun](https://bun.sh) 1.4.0 | yes | yes |
| `git` | yes | yes |
| A container runtime | Apple `container` | Docker, or a CLI that speaks its verbs in `PATROL_DOCKER_CLI` |
| Services | `launchd`, nothing to enable | `systemd --user` experimental; foreground supervisor is the proven manager |
| A GitHub App | optional; private repositories and GitHub writes need it | |
| OmniPatrol | preview; sandbox runs on macOS | same preview; no sandbox here; `setup --check` reports limits |

Nothing needs `sudo`; `setup` checks this and both loopback ports first: free, or held by this installation.

## 1. The one configuration file

`~/.config/patrol/patrol.yaml` is the only file you write: the deploy derives every module's configuration from it,
generates every credential, and pairs the modules that offer an integration with the ones that use it. The only
secrets you may write are the GitHub App's (`PATROL_APP_ID`, `PATROL_APP_KEY_FILE` (an absolute path),
`PATROL_APP_INSTALLATION`) in `~/.config/patrol/secrets.env` (`0600`), which `setup` also writes when asked.
[`contract/config/example.yaml`](../contract/config/example.yaml) itself:

```yaml
# ~/.config/patrol/patrol.yaml: the one configuration file of a Patrol installation.
version: 1
instance: example-host
state_dir: ~/.patrol
postgres:
  port: 5432
shell:
  port: 3210
  trusted_hosts: [patrol.example.test]
github:
  owner: acme
  app_login: acme-patrol[bot]
  project:
    number: 1
    stage_field: Status
deploy:
  operators: [alice]
  # Exact check names: each matrix leg of a patrol branch PR is its own check. On an account without arm
  # runners the two arm legs never run, and a required check that never runs blocks forever.
  required_checks:
    - "test (shard 1, ubuntu-24.04)"
    - "test (shard 1, ubuntu-24.04-arm)"
    - "test (shard 2, ubuntu-24.04)"
    - "test (shard 2, ubuntu-24.04-arm)"
    - hostile-host
repositories:
  acme/web:
    operators: [alice]
    required_checks: ["test (shard 1, ubuntu-24.04)"]
  acme/api:
    operators: [alice, bob]
    required_checks: ["test (shard 1, ubuntu-24.04)", hostile-host]
modules:
  omnipatrol: {}
  tracepatrol: {}
  contextpatrol: {}
```

Required are `version`, `instance`, `github.owner`, `deploy` and `repositories`; everything else has a default, and
`modules` names the backends to install. An unknown key is an error that names it.

Check names are exact. A branch PR of patrol runs five checks — `test (shard 1, ubuntu-24.04)`,
`test (shard 1, ubuntu-24.04-arm)`, `test (shard 2, ubuntu-24.04)`, `test (shard 2, ubuntu-24.04-arm)` and
`hostile-host` — no `lint` or `build`; release, preflight, alert and install checks belong to other workflows and
do not run there. Without arm runners the arm legs never run, so requiring them blocks forever.
These five are the default for `deploy` only; your own repositories start with no check required.

### A public installation

A public installation needs no App and no `secrets.env`: clone, pinned-release fetch and gate reads go anonymously;
a private repository or a write needs the App ([deploy.md](deploy.md#a-public-installation)).

## 2. `deploy.sh setup`

```sh
git clone https://github.com/patrolworks/patrol ~/patrol-bootstrap
cd ~/patrol-bootstrap && bun run setup
deploy/deploy.sh setup
```

Seven steps, in order, each skipped when done: prerequisites; `patrol.yaml` from your answers, once it passes the
contract; the GitHub App, when this installation has one; the base and the modules of `modules` at the
`modules.json` pins; the shell's first user (its CLI takes the password); what each module still misses, running
its `setup` when blocking; and the doctor. Then use `~/.patrol/current/patrol/deploy/deploy.sh` and delete the clone.

## 3. What `--check` shows

`deploy.sh setup --check` asks nothing and changes nothing: it verifies all seven steps, prints one line each plus
what is missing, and exits `1` when something blocking is missing. Without a terminal and without `--check`,
`setup` prints the same list and exits `2`. A real run, port 3210 taken (free machine: `ok prerequisites`):

```
$ deploy/deploy.sh setup --check
FAIL prerequisites: 127.0.0.1:3210 is free for the shell: another process holds 127.0.0.1:3210
FAIL patrol.yaml: Write ~/.config/patrol/patrol.yaml
  no GitHub App: the public repositories are read anonymously; a card or a private repository needs one
ok github-app
-- install: after patrol.yaml
-- first user: after the install
ok modules
-- doctor: after the install
BLOCKING port:shell: 127.0.0.1:3210 is free for the shell: another process holds 127.0.0.1:3210 (set shell.port in patrol.yaml to a free port, or stop what holds 3210)
BLOCKING config:patrol.yaml: Write ~/.config/patrol/patrol.yaml (patrol setup)
```

`ok` is done, `FAIL <step>` is what it found, and `-- <step>: after <other>` needs an earlier step. The closing
list repeats each item with its fixing command and whether it blocks.

## 4. `deploy.sh doctor`

One line per verification, `ok` or `FAIL` with the reason, and exit `1` if one failed: each installed module's
`health.ready`, its `lifecycle.verify` and its own `lifecycle.doctor` when it declares one; a login into the shell
as a user the doctor creates for the run and removes afterwards; and `/api/modules`, listing every installed module.

```
$ deploy/deploy.sh doctor
FAIL shell.login: the shell is not installed
```

The base doctor prints only `ok` or `FAIL` for contextpatrol. Its own doctor, in its installed tree, prints
`waiting <repository>: no mirror yet` while the mirror is confirmed absent and the service answers — the bridge is
still writing the first mirrors, not a failure — and `ok` after the sync. A mirror (or mirrors root) that cannot be
inspected is a `FAIL`, never `waiting`.

## A version 1 installation is a new one

There is no in-place migration and no import of another installation's configuration or data: preserve its backups
and state, choose a directory, namespace and free ports for this one, or shut the other down in a window you control.

## After the install

- Expose the shell over HTTPS and manage its users: [deploy.md](deploy.md#reverse-proxy-and-login-throttling),
  [deploy.md](deploy.md#shell-users).
- Add, remove, rotate, update or roll back a module: [deploy.md](deploy.md#commands-deploysh).
- What a backend needs — harnesses, sandbox, providers — is in its `docs/operations.md`:
  [OmniPatrol](https://github.com/patrolworks/omnipatrol/blob/main/docs/operations.md),
  [TracePatrol](https://github.com/patrolworks/tracepatrol/blob/main/docs/operations.md),
  [ContextPatrol](https://github.com/patrolworks/contextpatrol/blob/main/docs/operations.md).
