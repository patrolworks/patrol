# Correlation

**Version:** 1

Names the three modules share. No module redefines them.

| Name                               | Value                                                                                                                                                                       |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Instance                           | `runtime.instance` in the module configuration, `^[a-z][a-z0-9-]{1,30}$`                                                                                                    |
| Database epoch                     | `meta.epoch` in the OmniPatrol database: Unix seconds of its creation, in base 36                                                                                           |
| Session (`gen_ai.conversation.id`) | `<instance>-<epoch>/P-<n>` for a card, for example `example-host-t5x2k1/P-7`, or `<instance>-<epoch>/I-<n>` for one `/improve` run, for example `example-host-t5x2k1/I-1`   |
| Producer OTel attributes           | `patrol.instance`, `patrol.issue`, `patrol.card`, `patrol.stage`, `patrol.attempt`, `patrol.slot`                                                                           |
| Issue                              | in the `patrol.issue` attribute, `<owner>/<repo>#<n>` (for example `acme/calc#7`); in memory's `metadata.issue`, only `<n>`, because the scope already fixes the repository |
| Scope                              | `patrol-<owner>_<repo>` (current rule: `_` becomes `__`, `.` becomes `_d`), up to 64 characters                                                                             |
| Memory tags                        | `kind:<finding\|gate\|operator-feedback\|ci-failure\|ci-resolved\|ci-superseded>` and `phase:<spec\|plan\|build>`                                                           |
| Memory metadata                    | `issue`, `category`, `location`, `summary`, `selection_id`, `execution_id`, `ci_key`, `ci_sequence`, `check`, `sha`, `delivery`                                             |
| Context profiles                   | `implementation`, `review`                                                                                                                                                  |
| Agent context kinds                | `memory`, `codebase`, `repo`, `impact`                                                                                                                                      |
| Pull request review providers      | `open-code-review`, `codex-github`                                                                                                                                          |

- A session never repeats between OmniPatrol databases, because the epoch changes with every new database.
- One `/improve` run uses `I-<n>`, with `patrol.stage = "improve"` and no `patrol.card`; it does not belong to a card.
- A module that does not know a name does not invent it: absent is absent.
- ContextPatrol only uses `repository` and `commitSha`. It receives no session.
