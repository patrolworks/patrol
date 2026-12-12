# CI

Two proofs of the same model: the family's own gate (`bun run check`, and for `patrol` a real installation on top of
it), and the machine that runs it. Everything here runs on a machine GitHub owns: nothing waits for a runner of
anyone's, and nothing needs a secret of the repository.

## What runs, and where

| Workflow | What it proves |
| --- | --- |
| `ci.yml` | the shared model, synced from [`tooling/ci.yml`](../tooling/ci.yml) into every repository of the family: `lint`, `test` and `build` on `ubuntu-24.04`. The suites that need a database get a disposable PostgreSQL 17 as a Docker service container, and `PATROL_TEST_POSTGRES_URL` as its address |
| `install-linux.yml` | a real installation with Docker: the base always, then each module and the family, each case asked for by name in a matrix. `scripts/install-e2e/runner.ts` earns the service manager (`systemd --user`, or the deploy's own supervised processes where the runner has no user manager), and `scripts/install-e2e/linux.ts` checks the setup, installs, checks again, installs a second time (nothing may change), doctors, removes every module, and ends with an engine that holds nothing of the run |
| `release-linux.yml` | the same installation, at the pins published in `modules.json`, on `ubuntu-24.04` and `ubuntu-24.04-arm`, dispatched by hand: a tag follows green evidence, never the other way round. Each case carries a profile — `full` is a gate of the release, `partial` is a diagnosis (the sandbox cannot run there), `blocked` needs a tool the runner lacks — and a release with a partial or blocked case is not green |
| `main-alert.yml` | an issue per workflow that went red on `main`, closed again when it comes back green |

## A fork runs what a branch runs

The public lane names no secret of the repository. That is the design and not a promise: the repositories are public,
so every read an install makes is anonymous ([github-source.ts](../deploy/github-source.ts)), and a pull request from a
fork runs exactly what a branch of the repository runs. The one secret any of these files may name is
`secrets.GITHUB_TOKEN`, which GitHub gives every run and reads only for a fork. Every checkout is
`persist-credentials: false`, and every action is pinned to a commit.

A pull request installs the checkout under test as the base — `PATROL_INSTALL_REMOTE_PATROL` — and the public `main` of
each module, since `modules.json` carries no pins until a release locks them. The release workflow does the opposite: it
reads the pins and nothing local.

## What a job proves, and what it does not

| Proved by the job | How |
| --- | --- |
| the install of the base and of each module, at the pins | `deploy.sh install`, read back from `~/.patrol/installed/` |
| the order of a release: the base at its own pin, then the modules installed by that base | `release-linux.yml` installs the base, adds the modules to `patrol.yaml`, and calls `~/.patrol/current/patrol/deploy/deploy.sh install <module>` — no development head, no second resolution of the base's SHA |
| the configuration, the ports and the namespace | `deploy.sh setup --check` before and after; the plan avoids the family's default ports |
| login, health, the shell's module list | `deploy.sh doctor`, whose verification user is created and removed |
| a second install changes nothing | the installation records are compared byte for byte |
| the paired credentials | every `uses` of every installed module has its `PATROL_<ID>_<SECRET>` in the module's own secrets file — names only, never values |
| rotation, removal, data kept | `deploy.sh rotate`, then `remove` without `--purge`, and a sentinel row written into each module's own database: it has to survive the remove and be found again after the module is reinstalled at its pin. A PostgreSQL that is merely alive proves nothing |
| the engine answered | the cleanup is read from three listings — containers, volumes, networks — and an engine that does not answer is a failure of the proof, never an empty engine |
| the engine is clean | no container, volume or network of the family is left, before and after the run |

Not proved by any job, and not claimed:

- **Agents running.** A CI home declares a local backend and a discovery-only provider: the module answers what it
  would ask an engine, and no sandbox ever starts. An agent turn is proved only by a real installation.
- **OmniPatrol's sandbox on x86_64.** Its image is built from arm64-only binaries; the module installs, its doctor
  reports the sandbox, and the job excuses exactly `optional platform:arch:` and the gateway/image causes of
  `omnipatrol.doctor` (`doctorExcuses`, x86_64 only, matched one by one). Any other failure, on either architecture,
  fails the job: a missing database or a refused login is never an architecture. The case is a `partial` profile, and a
  partial case fails its job: no input turns a diagnosis into a gate of the v1 release.
- **OmniPatrol on arm64** until the runner carries the OpenShell CLI of the pinned version: `scripts/install-e2e/linux.ts`
  refuses the case with that sentence rather than installing a fake. The case is in the arm matrix as `blocked`, and a
  release that includes it is not green: nothing is dropped from the acceptance.
- **`rollback`.** It needs a previous release to go back to, so it is proved where two releases exist — an upgrade on a
  real machine — and not by a single-release job.
- **systemd** when the platform job falls back: the run says `::warning::` and the case runs on the deploy's supervised
  processes.

## Both engines are supported

The install lane installs on Docker, which is what a hosted Ubuntu runner has. The deploy itself does not choose for the
family: the same installation runs on Apple `container` behind the runtime contract ([runtime](../contract/runtime)),
and nothing in `deploy/` or in `scripts/install-e2e/` is written against one engine's names. What the deploy asks of a
manager is asked of `systemd --user` or of the deploy's own supervisor, earned by the proof of the platform job.

## The actions, and the pins to update

| Action | Pin | Where |
| --- | --- | --- |
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` (v4) | every workflow |
| `oven-sh/setup-bun` | `0c5077e51419868618aeaa5fe8019c62421857d6` (v2) | every workflow |

Updating one is one commit that touches every copy: `scripts/sync-module.ts` moves `tooling/ci.yml` into each module,
and `bun scripts/sync-module.ts --check` refuses a copy that drifted.
