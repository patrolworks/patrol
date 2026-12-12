# Patrol architecture

Patrol takes one issue through Spec, Plan and Build with several candidate agents, records what happened, and shows it.
The **shell** is the interface: one sign-in, one address in the browser, one menu. Each **module** is a backend: it owns
its data, its configuration and its services, and serves the shell over HTTP.

| Repository | Responsibility |
| --- | --- |
| `patrol` | the shell (`apps/shell`), the contracts and tooling that the modules share, the skills, the suite documentation and the deploy |
| `omnipatrol` | the bridge between issues, the Spec, Plan and Build stages, agents, their execution environments |
| `tracepatrol` | telemetry intake and queries, and memory for agents |
| `contextpatrol` | repository code context, from a local directory or a Git mirror, and its read API for the shell |

All four are repositories served by Patrol itself: changes go through issue, Spec, Plan, Build and pull request, and
enter with [`/deploy`](deploy.md). Other repositories: [link a repository](link-repository.md).

## The shell

```
browser ──cookie──► shell (apps/shell, Bun; launchd com.patrol.shell / systemd patrol-shell.service)
                      ├─ /            the app, with the areas of the installed modules
                      ├─ /auth/*      login, logout, who am I
                      ├─ /api/modules the modules that are installed and healthy
                      ├─ /api/patrol/*  ─► omnipatrol   (service token, read or operator)
                      ├─ /api/trace/*   ─► tracepatrol  (read credential)
                      └─ /api/context/* ─► contextpatrol (one read credential)
```

The shell is the only exposed port; the modules listen on internal addresses. It owns user authentication (users,
sessions and login attempts live in the `patrol` database), the design system and every screen. A module never holds a
screen and the browser never receives a module token: only a session cookie.

The shell's route allowlist and area list live in the shell itself
(`apps/shell/src/server/modules/<id>.ts` and `apps/shell/src/client/areas/`). The module manifest (`patrol.module.json`)
describes services, health, secrets and configuration; it does not declare routes or screens. The shell forwards only
what a route allows and only to a role that allows it, injects the module's credential, and passes back `content-type`
and the body.

## State

All persistent state is PostgreSQL 17, one database and one role per module, named by `PATROL_<ID>_DATABASE_URL` in the
module's secrets file. The shared instance is a component of the deploy, not of a module. Each module owns one numbered
`0001_init.sql` and applies it through the shared runner ([database contract](../contract/database/convention.md)).
The deploy provisions a module's database when it installs that module.

The other shared state is code: `<state_dir>/mirrors` holds one bare mirror per configured repository, written by the
module that publishes code and read by the module that serves context. The deploy creates the folder and never writes
a mirror; a module that reads them treats a missing or empty one as a repository it cannot answer for.

## Integration

```
                 ┌──────────────────── OmniPatrol (works on its own) ────────────────────┐
 operator ──►    │ CLI ─► board_requests ─► bridge ─► PostgreSQL (database omnipatrol)   │
   (through the │                                       │                               │
    shell)      │  ports, each with a `none` or `local` implementation:                 │
                 │   Tracker ......... local | github | forgejo                          │
                 │   Code ............ local | github | forgejo                          │
                 │   Mirror .......... none  | github-project                            │
                 │   PullReviewer .... none  | open-code-review | codex-github            │
                 │   Telemetry ....... none  | tracepatrol (OTLP)                        │
                 │   Memory .......... none  | tracepatrol (MCP)                         │
                 │   Context ......... none  | contextpatrol (MCP)                       │
                 └──────────────────────────────────────────────────────────────────────┘
                       │ OTLP + MCP (`trace` contract)      │ MCP and read API (`context` contract)
                       ▼                                    ▼
                 TracePatrol (any OTLP producer)      ContextPatrol (CLI over a directory or mirror)
```

Suite rules:

- **Every port has a null implementation.** The core never tests "if there is GitHub". It calls the port, and the
  `none` implementation answers empty. The core's tests run with everything `none` and the `local` backend.
- **Integration only through the contract in this repository.** No module imports another's code, reads another's
  database or depends on a folder layout that is not in the contract.
- **An integration that is down degrades, never blocks.** This holds for memory, telemetry, context and pull request
  review. Every degradation is recorded on the card with its reason.
- **The determinism of the choice does not change.** No external module votes on the winner. Memory and context are
  inputs pinned per attempt. Pull request review produces findings that come back as rework feedback, never as a score.

Between modules an integration is declared twice and connected once: a provider names it under `offers` and a consumer
under `uses`, both in its `patrol.module.json`, and the deploy pairs them — copying a `static` credential, or asking
the provider's `grant` for a token bound to that consumer and instance. The consumer learns the address and the name
of the variable through the `ConfigureInput` its own `configure` receives, so a module never hardcodes another's port
or secret. A consumer whose provider is not installed runs without that integration: no module requires another.

The contracts are [`shell/1`](../contract/shell/README.md), [`trace/1`](../contract/README.md),
[`context/1`](../contract/contextpatrol/README.md) and [`correlation/1`](../contract/correlation.md), plus the
[config](../contract/config/README.md), [database](../contract/database/convention.md),
[module](../contract/module/README.md) and [runtime](../contract/runtime/README.md) conventions every module follows.

## How to evolve the boundary

Each module controls its code, dependencies, configuration, data, tests and versions, and works from its own clone.
The shell is the only place a screen is written; a module that needs one does not contribute an area — the screen and
its route are shell source changes. What the modules must keep together has its source here and a versioned copy in each one
([maintenance](maintenance.md)). `deploy/` does not import the modules' code: it reads `patrol.yaml`, their manifests,
the GitHub API, and runs each module's own commands — including the `configure` that writes the module's own
configuration file.
