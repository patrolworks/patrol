# patrol

Patrol takes one GitHub issue through Spec, Plan and Build with several candidate agents, and records what happened so
they can be compared. This repository is what the modules share, and what updates them.

The **shell** (`apps/shell`, in this repository) is the interface: one sign-in and one address in the browser, where
each module's area appears when that module is installed. The modules are backends.

| Repository                                                      | What it is                                                                                                 |
| --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `patrol` (this one)                                             | the shell, the contracts and tooling the modules share, the skills, the suite documentation and the deploy |
| [`omnipatrol`](https://github.com/patrolworks/omnipatrol)       | the bridge: issues, agents, sandboxes, pull requests                                                       |
| [`tracepatrol`](https://github.com/patrolworks/tracepatrol)     | OpenTelemetry GenAI telemetry, queries and memory                                                          |
| [`contextpatrol`](https://github.com/patrolworks/contextpatrol) | repository code context, from a local directory or a Git mirror                                            |

Each repository has its own code, CI and versions, and is updated on its own with `/deploy`.

## What 1.0 supports

| Part | Scope | Evidence |
| --- | --- | --- |
| `patrol` (shell, deploy, contracts) | supported on Linux x86_64 and arm64, with Docker | the hosted release run: install, first user, login, doctor, rotation, removal, data kept, clean engine |
| `tracepatrol` | supported, same architectures | the same run, its own module case on both |
| `contextpatrol` | supported, same architectures | the same run, with a mirror of the configured repository |
| `omnipatrol` | **preview**: on Linux it installs and is diagnosed, and no agent turn runs. On x86_64 the sandbox image is built from arm64-only binaries; on arm64 the runner lacks the OpenShell CLI the build needs. macOS with an OpenShell of its own is the intended path, not a proven one | a diagnosis, not support: the matrix marks it `partial` on x86_64 and `blocked` on arm64 |
| `systemd --user` as the service manager | **experimental** — the proven manager is the deploy's own foreground supervisor | the hosted run proves `foreground`; `require_systemd` makes a run fail rather than pretend |

No agent turn is proven by 1.0: the hosted matrix proves the installation, the services, the shell, the modules and the
removal. macOS on Apple Silicon with Apple's `container` is not gated by the release CI; a manual acceptance on a real
machine is recorded in the GitHub release of this version. See [install](docs/install.md) and
[deploy](docs/deploy.md) for the macOS path, and [release notes](docs/release-notes.md) for the scope.

Release notes: [docs/release-notes.md](docs/release-notes.md).

- [Architecture and limits](docs/architecture.md) · [Operations](docs/operations.md) · [Deploy](docs/deploy.md)
- [Maintenance](docs/maintenance.md) · [Link a repository](docs/link-repository.md) · [Review guide](docs/review.md)
- [Contract](contract/README.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [License](LICENSE)
- [Shared machine](docs/shared-machine.md): read it before touching an existing installation

Tests require an isolated PostgreSQL 17 instance and an administrative `PATROL_TEST_POSTGRES_URL`. The helper creates
and removes a separate database for each test. Never point it at an instance containing valuable data. For example,
with a local container runtime and a free loopback port:

```sh
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
docker run --rm -d --name patrol-test-postgres -e POSTGRES_PASSWORD -p 127.0.0.1:55432:5432 postgres:17
export PATROL_TEST_POSTGRES_URL="postgres://postgres:${POSTGRES_PASSWORD}@127.0.0.1:55432/postgres"
bun run setup && bun run check
docker stop patrol-test-postgres
unset POSTGRES_PASSWORD PATROL_TEST_POSTGRES_URL
```

Run the cleanup even if a check fails. The test container and its anonymous volume are removed when stopped.

## License

MIT. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
