# Maintenance

Shared contracts (`shell`, `module`, `runtime`, `database`, `contextpatrol`, `trace`, and `correlation`) live under
`contract/` in this repository. Modules synchronize the contracts and shared skills listed for them in `modules.json`.
`design/` belongs exclusively to the shell (`apps/shell`); modules carry no copy.

Suite changes (architecture, common practices, contract, deploy) start here. A module's changes live in its own
repository. Every pull request enters by squash merge.

## Change a contract or skill

1. Update the relevant files under `contract/` or `.agents/skills/`:
   - `contract/shell/` (`contract/shell/version`) — HTTP surface consumed by `apps/shell`
   - `contract/module/` (`contract/module/version`) — module manifest and lifecycle conventions
   - `contract/runtime/` — container runtime adapter (`ContainerRuntime`)
   - `contract/database/` — PostgreSQL 17 role, URL, and `0001_init.sql` runner convention
   - `contract/contextpatrol/` (`contract/contextpatrol/version`) — context MCP and HTTP contract
   - `contract/README.md` (`contract/version`) — `trace` OTLP + MCP contract
   - `contract/correlation.md` (`contract/correlation.version`) — cross-module correlation attributes
2. Commit and squash-merge the pull request in `patrol`.
3. In each module that carries a copy according to `modules.json`, sync from that revision in a clean clone of `patrol`:

   ```sh
   bun scripts/sync-module.ts omnipatrol /path/to/omnipatrol
   bun scripts/sync-module.ts tracepatrol /path/to/tracepatrol
   bun scripts/sync-module.ts contextpatrol /path/to/contextpatrol
   ```

   The same command with `--check`, at the module's `patrol.lock.json` revision, verifies the copy.
4. Commit the synced files and updated `patrol.lock.json` in the module's pull request with tests adjusted.
5. **Compatibility matrix:** optional modules install and run independently, and `modules.json` records the supported
   contract versions when modules are installed together.

## Cut a release

The release history is the release: a snapshot `S` is a root commit, `A` its child and `B` the child of `A`, so a
published tag carries the version and nothing of what came before it. Each module candidate `M` is a single root
commit. The trees are what the cut keeps; the commits that led to them are not published.

Before the cut, from the release checkout, all five hold:

```sh
git rev-list --max-parents=0 B | head -1        # is S
git rev-list --count B                          # is 3, S to A to B
git -C ../omnipatrol rev-list --count HEAD      # is 1, and so is each module's
```

The snapshot carries no pin — the cut empties `release.modules` by code (`scripts/release/snapshot.ts`), so a root that
points at commits the cut rewrites cannot be shipped:

```sh
git show S:modules.json | jq -c .release.modules   # is {}
```

Then, for each module, the caller names the module's own lock revision, the copy is the source's, and the snapshot is
the tree of the commit the cut was made from:

```sh
bun -e '
import { callerProblem } from "./scripts/install-e2e/module-caller.ts";
import { readFileSync } from "node:fs";
for (const m of ["omnipatrol","tracepatrol","contextpatrol"]) {
  const text = readFileSync(`../${m}/.github/workflows/install-e2e.yml`, "utf8");
  const lock = JSON.parse(readFileSync(`../${m}/patrol.lock.json`, "utf8")).revision;
  console.log(m, "->", callerProblem(text, lock) ?? "ok");
}'
bun scripts/sync-module.ts --check omnipatrol ../omnipatrol
bun scripts/sync-module.ts --check tracepatrol ../tracepatrol
bun scripts/sync-module.ts --check contextpatrol ../contextpatrol
```

## Care

| Change               | Care                                                                                            |
| -------------------- | ----------------------------------------------------------------------------------------------- |
| `.github/workflows/` | manual: the Patrol App does not have the `workflows` permission                                 |
| Database migration   | add a new numbered file, never edit an applied one; `deploy/` asks for `/deploy confirm`        |
| `deploy/`            | the deploy service starts using the new version only after `/deploy confirm` on a `patrol` card |

A new module registers its repository, installation mode, and synced paths in `modules.json`, provides a valid
`patrol.module.json` manifest, and passes `bun run check` with `AGENTS.md` matching the suite conventions.
