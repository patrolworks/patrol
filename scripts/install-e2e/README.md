# install-e2e

The proof that a Patrol installation works: a real install, from a real clone, on a real container engine, exercised
until it is idempotent. Two ways in, one scenario — `scenario.ts` is the sequence, and both entry points run it.

| Entry point                                       | Where                                               | Who                                                       |
| ------------------------------------------------- | --------------------------------------------------- | --------------------------------------------------------- |
| `.github/workflows/install-e2e.yml` → `live.ts`   | the family's own runner, `[self-hosted, patrol-ci]` | every pull request, and a module PR with its own revision |
| `bun run install-e2e:local [base\|all\|<module>]` | the same runner, by hand                            | whoever is debugging an install                           |

## The machine

Everything runs as the runner's own user, `ci`, in a home made for the run and removed at the end — units, containers,
volumes, the home itself, whether the run passed or failed. That user's container daemon is its own, so the fixed names
the deploy uses (`patrol-postgres`, the `patrol` network, `patrol-contextpatrol`) do not meet an installation.

**`local.ts` refuses every other user.** On a machine that carries an installation, the daemon of the user at the
keyboard is the daemon that installation runs on, and a local run would recreate and remove it. A hand run also needs
`PATROL_E2E_RUNNER=ci` and what a job would have handed over: `PATROL_CI_APP_ID`, `PATROL_CI_INSTALLATION_ID`,
`PATROL_CI_APP_KEY`, `PATROL_CI_GIT_TOKEN` and `PATROL_CI_PATROL_SHA`. Missing names are listed; no value is printed.

## Ports

The loopback belongs to the machine, not to the user, so the two ports the base needs (`postgres.port`, `shell.port`)
are picked free at the start of the run and written into the run's `patrol.yaml` — never one of the family's own
(3202, 3204, 3210, 3212, 4318, 5432).

A module's port is not this job's to pick: it comes from the module's manifest. **The module cases are therefore
skipped until an installation can choose them** (a namespace, `module_ports`, `PATROL_LISTEN_PORT`). In the workflow
the legs are gated on the repository variable `PATROL_E2E_MODULES`; in `local.ts` they are refused with that reason.
`base` runs today.

## What a run takes back

A run that failed used to leave its residue behind, and the names an installation uses are fixed — so the next run
found the previous run's `patrol-postgres` still up, and its `/backups` mount pointing at a home that was already
gone. The job now clears the engine **before** it installs and **again** at the end, whether it passed or not:

- the containers of the family, listed from the engine and asked for by name when a listing does not answer;
- its volumes, and the `patrol` network — an empty network left behind still holds a subnet, and subnets run out;
- the supervised processes of a home that is already gone, found by what they run;
- and, last, the home of this run.

Each removal is printed. The teardown is refused, without one command reaching the engine, for any user other than
`ci` — on those the same names belong to the installation in use. A failure is printed **before** the teardown runs,
so the containers and the logs a diagnosis names are still there, and the teardown's own lines cannot push the reason
out of the log.

## What a failure prints

Every step that fails carries a `diagnosis:` block: `docker ps -a` or `container ls` as the engine answers it, the last
80 lines of every container of the run, and the last 80 lines of every `<state_dir>/logs/*.log` the service manager
wrote — all through one redaction, which hides the CI credentials, every value of every `*secrets.env`, the base64 of
the git extra header, and any private key block. A command that does not answer is killed at its own budget (60s by
default, 5 minutes for `setup --check` and `doctor`, 45 for an install) and the error carries what it had printed.

Two things are excused by name, because a runner cannot have them and the run says so in the log instead of hiding
them: `FAIL omnipatrol.doctor` (the sandbox host — an arm64 image and a gateway service) and
`optional platform:arch` (the same, reported by the module as something missing). Nothing else is excused.

## Files

| File                                | What it is                                                                                        |
| ----------------------------------- | ------------------------------------------------------------------------------------------------- |
| `live.ts`                           | the scenario against a real machine, and the gates that decide who may run it                     |
| `local.ts`                          | the hand-run entry point: the `ci` user, the target, and the same scenario                        |
| `scenario.ts`                       | the sequence itself: install, first user, check, doctor, install again, rotate, remove, reinstall |
| `home.ts`                           | the disposable home: `patrol.yaml`, the App key, a local repository, a fake harness, free ports   |
| `runner.ts`, `probes.ts`, `unit.ts` | the runner's own proof: engine, tools, and the service manager it earns                           |
| `release.ts`, `images.ts`           | the pinned revisions of one run; `images.ts` builds and probes one image on its own               |
| `snapshot.ts`                       | what "a second install changed nothing" means: content, mode and links, logs aside                |
| `exec.ts`, `testing.ts`             | the subprocess port of this folder, and the fakes its tests run on                                |

`images.ts` still asks a `docker` binary directly, and its health probe publishes an ephemeral host port and asks the
engine which one it chose — a verb the runtime port does not have. It is not part of the workflow; converting it to
the port needs that decision first.
