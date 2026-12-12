# The machine an installation shares

Read this before touching anything a Patrol installation created, whether you are a person or another agent. Some work
takes hours and stops, or fails silently, when what it uses is restarted.

## What belongs to an installation

The names below are the defaults; an installation may use another prefix, and the deploy records which one it uses.

| What | Name |
| --- | --- |
| The shared PostgreSQL (container) | container `<prefix>-postgres`, volume `<prefix>_postgres`, published on `127.0.0.1:5432` (or `postgres.port` in `~/.config/patrol/deploy.yaml`) |
| The tracepatrol stack (Apple `container` or Docker) | network `patrol`, containers `tracepatrol-*`, volumes `tracepatrol_*`, images `patrol-tracepatrol:*` |
| Optional ContextPatrol (Apple `container` or Docker) | container `patrol-contextpatrol`, images `patrol-contextpatrol:*`, its own configuration file and a loopback port |
| Services (launchd on macOS, systemd user units on Linux) | `com.patrol.shell` / `patrol-shell.service`, `com.patrol.deploy` / `patrol-deploy.timer`, `com.patrol.boot` / `patrol-boot.service`, and one unit per module service |
| Sandboxes (OpenShell) | its gateway on the loopback, providers `patrol-*`, its sandbox image, sandboxes labelled for Patrol |
| Folders | `~/.patrol`, `~/.config/patrol`, and the state directory named in `~/.config/patrol/deploy.yaml` |
| Ports | the shell's port (3210 by default), the gateway (4318) and query (3202) |

## Rules

**Do not stop, restart, recreate, upgrade or remove** what is in the table, and do not change the folders. Do not use the
ports for anything else.

**Ask before** any action that reaches the whole machine:

- stopping or restarting the container runtime, creating or deleting networks, any `prune`;
- restarting the sandbox gateway, the machine itself, or changing its firewall, VPN, DNS or network sharing.

A resource another installation created is not yours: the deploy labels everything it makes with its prefix and refuses
a resource of the same name with another one. Note the time of what you do — if something falls, that is what lets the
cause be found.

## Before maintenance that affects a running installation

```sh
run=~/.patrol/current/omnipatrol/deployment/service/run.sh
$run drain      # stops dispatching; repeat until "0 execution(s) still active"
$run status     # no card running
```

Afterwards: `$run drain --off`, `$run doctor` and the health of each module.

## Check that everything is up

```sh
curl -s http://127.0.0.1:4318/health   # gateway
curl -s http://127.0.0.1:3202/health   # query
~/.patrol/current/omnipatrol/deployment/service/run.sh doctor
```

## When a container network loses its interface

A container runtime gives each network with a running container one virtual interface; when they run out, a new
network takes another stack's, and empty networks can hold the allocator too.

- **Symptom:** the health checks time out; the containers show `running` but do not see each other; the bridge records
  that memory is unavailable.
- **Effect:** the cards' work continues, without memory; telemetry stays in the bridge's database and is sent later. A
  deploy that checks the stack fails and goes back. Nothing warns on its own.
- **Before fixing:** find out where the free interfaces went. Restarting this installation only takes another one's.
- **Fix**, with a free interface (the data stays in the volumes): stop and start the stack of the module that lost it.

  ```sh
  cd ~/.patrol/current/tracepatrol
  bun run stack stop && bun run stack start
  ```
