# Review guide

Review fixed commits, in throwaway clones under `/Users` (the Apple `container` builder does not see the code in
`/private/tmp`). Preserve the installation in use.

| What | Where | Command |
| --- | --- | --- |
| Skills, sync and deploy | `patrol` | `bun run setup && bun run check` |
| Module | `omnipatrol`, `tracepatrol` | `bun install --frozen-lockfile && bun run check` |
| Copies equal to the `patrol.lock.json` revision | `patrol`, at that revision | `bun scripts/sync-module.ts <module> <clone> --check` |
| Real databases and queue | `tracepatrol` | `bun run test:integration` (Docker), `bun run test:sdk` (`uv`) |
| End to end, throwaway stack | `tracepatrol` | `bun scripts/verify-producer.ts <omnipatrol clone>` |

Read `docs/architecture.md` and `deploy.md` here, the modules' `docs/architecture.md` and the code in `deploy/`.

**Do not run** `deploy/deploy.sh`, `apple-container`, `smoke`, `check-hindsight` or `test:live` without a request: they
touch the installation, publish to GitHub or spend a model. Do not read `~/.config/patrol/` or `~/.config/tracepatrol/`.

Where a defect costs most in the deploy:
- does something install a commit an operator did not approve?
- does an issue's text reach an argument, command or path?
- does a failure halfway leave `drain` on, the link broken or the stack in two versions without saying so?
- does a secret reach the script's output, the comment or the environment of the freshly installed code?
- does the deploy of one repository touch another?

For each finding: severity, file and line, condition and effect, preferably with a test that fails.
