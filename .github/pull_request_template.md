## Card

<!-- Which card in the open phase this pull request implements, in one line. -->

**Level:** normal | risk
<!-- keep one; risk = secrets, authentication, destructive operations on a machine, forge credentials, network -->

## Demo

<!-- The command run through the patrol binary or CLI, and the output it produced at the head SHA.
     (P0: the CI run is the demo.) -->

```sh
patrol ...
```

```text
(output)
```

## Negative proof

<!-- The test that fails without this change, and how you saw it fail. -->

- Test:
- Red without the change:

## SHAs

- **Base:** <!-- the main SHA this branch starts from -->
- **Head:** <!-- the head SHA that was reviewed and on which CI ran -->

## Scope

- **In:**
- **Out of scope:** <!-- what this pull request does not do; new ideas go to the maintainer's backlog -->

## Checklist

- [ ] `bun run check` passes locally and in CI on the head SHA.
- [ ] No secrets, machine paths or machine data in code, tests, fixtures or this description.
- [ ] Docs changed in this pull request if the behaviour changed.
- [ ] For `risk`: an explicit negative test for the risk.
