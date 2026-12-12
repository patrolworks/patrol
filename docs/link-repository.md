# Link a GitHub repository

Patrol works on any GitHub repository (and Forgejo or local backends supported by `omnipatrol`).

1. **App:** install the Patrol GitHub App on the repository. A repository belonging to another owner uses an app entry
   and token configured in `omnipatrol.yaml` (see the `omnipatrol` documentation).
2. **CI:** the repository's `required_checks` must run on candidate pushes, for example
   `on: {pull_request: {}, push: {branches: [main, "patrol/cand/**"]}}`.
3. **`omnipatrol.yaml`:** add the repository entry so `omnipatrol` watches and dispatches cards for it.
4. **`~/.config/patrol/deploy.yaml`:** if `deploy/` handles deployments for the repository, register `repos.<owner/repo>`
   with `backend.operators`, `backend.required_checks`, and optional `deploy` command (see [contract](deploy.md#command-contract)).
5. **Sandbox:** the default image provides Bun, Python (`uv`), and Node, and allows npm and PyPI registries.
   Another language requires its own image and policy inside the installed `omnipatrol` release (added via pull request
   to `omnipatrol`).
6. **tracepatrol (optional):** create the `patrol-<owner>_<repo>` scope and grant the token `read,write`.
7. Run `omnipatrol`'s `doctor` check and verify installation status with `~/.patrol/current/patrol/deploy/deploy.sh status`.

In a public repository, anyone can open an issue. Only operators can issue commands, so **read the issue body before `/start`**:
it is the specification the agents will follow.
