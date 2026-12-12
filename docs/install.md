# Install Patrol

One configuration file and one guided command. `deploy.sh setup` asks what only a person knows, installs the shared
PostgreSQL, the shell and the backends you chose, and ends with the doctor. Every step tests whether it is already
done and skips, so running it again resumes an installation that stopped. Every command is described in
[deploy.md](deploy.md); how the pieces fit is in [architecture.md](architecture.md).

## Requirements

| Need | macOS | Linux |
| --- | --- | --- |
| [Bun](https://bun.sh) 1.4.0 | yes | yes |
| `git` | yes | yes |
| A container runtime | Apple `container` | Docker, or a CLI that speaks its verbs in `PATROL_DOCKER_CLI` |
| Services | `launchd`, nothing to enable | `systemd --user` is experimental; the deploy's own foreground supervisor is the proven manager, and needs nothing enabled |
| A GitHub App | optional: a private repository needs it, and so does anything that writes to GitHub | |
| OmniPatrol | a preview on Linux, and its sandbox does not run there; macOS with an OpenShell of its own is the path | the same preview: `setup --check` reports what the module cannot do here |

Nothing needs `sudo`. `setup` checks all of this first, and the two loopback ports it needs (`postgres.port` and
`shell.port`): each is free, or already held by this installation.

## 1. The one configuration file

`~/.config/patrol/patrol.yaml` is the only file you write: the deploy derives every module's own configuration from
it, generates every credential, and pairs the modules that offer an integration with the ones that use it. The only
secrets you write may be the GitHub App's — `PATROL_APP_ID`, `PATROL_APP_KEY_FILE` (the absolute path of the private
key) and `PATROL_APP_INSTALLATION`, in `~/.config/patrol/secrets.env` (mode `0600`), which `setup` also writes when
you let it ask. The example below is [`contract/config/example.yaml`](../contract/config/example.yaml) itself:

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
  required_checks: [lint, test, build]
repositories:
  acme/web:
    operators: [alice]
    required_checks: [test]
  acme/api:
    operators: [alice, bob]
    required_checks: [lint, test]
modules:
  omnipatrol: {}
  tracepatrol: {}
  contextpatrol: {}
```

Required are `version`, `instance`, `github.owner`, `deploy` and `repositories`; everything else has a default, and
`modules` names the backends to install, each with the settings that module documents. An unknown key is an error
that names it.

### A public installation

An installation over public repositories needs no App and no `secrets.env`: the clone, the fetch of a pinned release
and the gate's reads go anonymously; a private repository or a write to GitHub needs the App ([deploy.md](deploy.md#a-public-installation)).

## 2. `deploy.sh setup`

```sh
git clone https://github.com/patrolworks/patrol ~/patrol-bootstrap
cd ~/patrol-bootstrap && bun run setup
deploy/deploy.sh setup
```

Seven steps, in order, each one skipped when it is done: the prerequisites; `patrol.yaml`, written from your answers
once it passes the contract; the GitHub App, when this installation has one; the install of the base and of the
modules of `modules`, each at the commit `modules.json` pins; the first user of the shell, whose password the shell's
own CLI takes on the terminal;
what each module still reports as missing, running that module's `setup` when it is blocking; and the doctor.
Afterwards use `~/.patrol/current/patrol/deploy/deploy.sh` and delete the clone.

## 3. What `--check` shows

`deploy.sh setup --check` asks nothing and changes nothing: it runs the verification of all seven steps, prints one
line per step and then what is missing, and exits `1` when something blocking is missing. Without a terminal and
without `--check`, `setup` prints the same list and exits `2`. A real run on a machine with nothing installed yet,
whose port 3210 is taken (on a free machine the first line reads `ok prerequisites`):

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

`ok` is a step that is done, `FAIL <step>` is what that step found, and `-- <step>: after <other>` is a step that
needs an earlier one, which has already said what it misses. The list at the end repeats each item with the command
that fixes it and whether it blocks.

## 4. `deploy.sh doctor`

One line per verification, `ok` or `FAIL` with the reason, and exit `1` if one failed: each installed module's
`health.ready`, its `lifecycle.verify` and its own `lifecycle.doctor` when it declares one; a login into the shell as
a user the doctor creates for the run and removes afterwards; and `/api/modules`, listing every installed module as
healthy. On a machine with nothing installed yet:

```
$ deploy/deploy.sh doctor
FAIL shell.login: the shell is not installed
```

## A version 1 installation is a new one

There is no in-place migration, and no import of another installation's configuration or data: preserve its backups
and its state, choose a directory, a namespace and free ports for this one, or shut the other one down in a window you
control. `deploy.sh setup --check` says what is still missing here.

## After the install

- Expose the shell over HTTPS and manage its users: [deploy.md](deploy.md#reverse-proxy-and-login-throttling),
  [deploy.md](deploy.md#shell-users).
- Add, remove, rotate, update or roll back a module: [deploy.md](deploy.md#commands-deploysh).
- What a backend needs of its own — harnesses, sandbox, review providers — is in its `docs/operations.md`:
  [OmniPatrol](https://github.com/patrolworks/omnipatrol/blob/main/docs/operations.md),
  [TracePatrol](https://github.com/patrolworks/tracepatrol/blob/main/docs/operations.md),
  [ContextPatrol](https://github.com/patrolworks/contextpatrol/blob/main/docs/operations.md).
