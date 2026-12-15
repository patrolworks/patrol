# AGENTS.md

How a change is made in this repository, by a person or a coding agent. The open phase and the roadmap are set by
the maintainer and stated on each card; deferred work lives outside this repository.

## Roles

- **Maintainer (PM):** approves the phase and its cards, and decides scope changes, merges, tags and paid calls.
- **Lead:** turns the phase into cards, assigns one developer and one reviewer per card, and enforces the cut rule.
- **Developer:** implements one card on its own branch and opens one pull request.
- **Reviewer:** one per pull request. Reviews the exact head SHA, with CI green on that SHA.

## The card

Each increment starts as a card with these fields:

- **Base:** the `main` SHA it starts from.
- **Demo:** a command run through the `patrol` binary or CLI, with the output it must show. A test that calls an
  internal function does not count as the demo. P0: `bun run check` green in CI on the head SHA.
- **Negative proof:** a test that fails without the change.
- **Out of scope:** what this card does not do.
- **Level:** `normal` or `risk` (see [Rigor](#rigor)).
- **Size:** one pull request, one day of work at most, one reviewer.

A card that will not fit in one day is split before work starts.

## Scope is frozen

- Only the open phase, as set by the maintainer, is built. Its cards do not change while it is open.
- A new idea, a refactor or a non-blocking finding goes to the maintainer's backlog, not into the open pull request.
- A fix enters the phase only if the defect breaks a card's acceptance.
- The maintainer's approved card is the specification for the pull request.

## Rigor

| level    | when                                                                                            | what it takes                                                                                                                                            |
| -------- | ----------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `normal` | everything else                                                                                 | a behaviour test, its negative proof, and `bun run check` green in CI on the head SHA                                                                    |
| `risk`   | secrets, authentication, destructive operations on a machine, forge credentials, network access | `normal`, plus an explicit negative test for the risk and a review against the risk checklist in the pull request template; a second opinion is optional |

The pull request declares the level, and the reviewer can raise it. A new rule enters this file only after the same
failure occurs a second time.

## Review and the cut rule

- The reviewer returns three lists: **blocking**, **not blocking** and **verified**. The not-blocking items go to
  the maintainer's backlog; they do not open follow-up pull requests during the phase.
- A card has **three attempts** of the build/review loop at most (rounds 1/3, 2/3 and 3/3). After that, or once it
  runs over its time limit, the lead cuts it: the card is split or its scope is reduced, never extended.

## Documentation

- Documentation lives under `docs/`; the repository root keeps only `README.md` and `AGENTS.md` as documentation.
- Docs are updated in the same pull request when behavior, commands, formats or boundaries change.

## Models and cost

- **No CI job calls a paid model.** CI uses deterministic fakes.
- A paid call needs all three of these:
  - a preflight test, green at that SHA, that passes the exact prompt and example through the real parser;
  - a written cap on calls and tokens;
  - the maintainer's explicit authorization for that card.
- An evaluation or A/B comparison is an experiment with its own budget, never a gate for a phase.

## Merge and tags

- Only the maintainer merges, or someone acting on a batch authorization the maintainer wrote down. The merge is a
  squash pinned to the approved head SHA, with CI green on that SHA.
- An approval is void when the head SHA or the scope changes.
- Never merge, tag, publish, rewrite history or push outside the branch you own. Tags belong to the maintainer.

## Security

- A secret never appears in an argument, log, receipt, fixture, error message or commit. Tests use synthetic
  secrets. A leaked secret is rotated; deleting it is not enough.
- A turn's workspace never receives a forge credential.
- This repository is public: no machine paths, user names or records with machine data.
- Never touch an installation, process, port, container or file you did not create for this task. No `sudo` and no
  global prune.
- When blocked, stop and report the reason. Never fall back silently.

## Evolve in place

This repository is improved where it stands. Nobody starts a parallel rewrite or a fresh repository to replace it.
A restart requires the maintainer's written decision, and that decision names the cause.

## Toolchain

Bun and TypeScript only. `bun run check` (typecheck, lint, tests) is what CI runs; run it before you push.
