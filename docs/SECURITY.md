# Security

## Trust boundaries

- **Local worktree runtime** is `local-trusted`: it runs as the operator's account without VM or network isolation.
  This is declared in receipts and `doctor`; the optional OmniPatrol extension provides an isolated OpenShell
  sandbox and is used only when requested or when a repository is untrusted. There is no silent fallback from a
  requested sandbox to local-trusted.
- **Human merge:** the merge of a pull request is always done by a person. No workflow, harness, extension or
  operator command merges code or force-pushes a protected branch.
- **Reviewer blindness:** the review task carries the candidate output, rubric and opaque ids; it does not carry
  the author's harness, model, vendor, cost or memory.
- **Extension boundary:** extensions never call each other and never read the core's database. Optional telemetry
  and context failures are recorded as degradation and do not block a turn.

## Credentials and secrets

- Model and forge credentials live only in the authorized Patrol process and are never placed in a turn workspace,
  prompt, command-line argument, log, receipt, error or commit. A leaked secret is rotated, not deleted.
- Tests use synthetic secrets generated at run time and scan arguments, logs, receipts and errors for leaks.
- The repository is public: no machine paths, user names or machine data in code, tests, fixtures, docs or commit
  history. CI runs gitleaks (self-test, tree and range) and the machine-path scanner.

## CI and paid calls

- No CI job uses the network or a paid model; CI runs deterministic fakes and fixtures.
- A paid call requires a written cap on calls and tokens, a preflight test green at the exact head SHA, an explicit
  policy for what may leave the machine, and explicit maintainer authorization for that card.
- A redaction pass runs before telemetry or lessons leave the core.
