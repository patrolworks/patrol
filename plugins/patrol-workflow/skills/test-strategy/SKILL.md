---
name: test-strategy
description: Use when you must find and run a repository's tests and linters, write the tests a plan names, or report test results.
metadata:
  project: patrol
  theme: test-strategy
  version: 1.0.0
---

# Test strategy

Work from the repository's own files, never from assumptions about its stack.

## Find the commands

1. Read `repo-instructions.md` first when it exists: it often names the exact commands.
2. Otherwise read the manifests and scripts at the repository root, and the CI configuration. The CI steps are
   the
   commands that must pass.
3. Prefer the narrowest command that covers your change, then run the full set once before you finish.

| Ecosystem  | Where the commands usually live                            | Typical commands                   |
| ---------- | ---------------------------------------------------------- | ---------------------------------- |
| JavaScript | `package.json` `scripts`, lockfile for the package manager | `npm test`, `npm run lint`         |
| Python     | `pyproject.toml`, `tox.ini`, `Makefile`                    | `python -m pytest`, `ruff check .` |
| Go         | `go.mod`, `Makefile`                                       | `go test ./...`, `go vet ./...`    |
| Java       | `pom.xml`, `build.gradle`                                  | `mvn test`, `gradle check`         |
| Rust       | `Cargo.toml`                                               | `cargo test`, `cargo clippy`       |
| .NET       | `*.sln`, `*.csproj`                                        | `dotnet test`                      |

These are examples. Use whatever the repository declares, and say in your report which file told you.

## Write the tests the plan names

1. Create exactly the tests the plan lists, with the names and assertions it gives, in the place the
   repository keeps
   its tests and in its test style (look at a neighbouring test first).
2. Run a new test before the code it covers and see it fail for the right reason; then make it pass.
3. Never delete, skip or weaken an existing test to make the suite pass.

## Report

1. Run the commands for real. Never claim a result you did not see.
2. Show only the failures, with the command that produced them, to keep the output small.
3. If a command cannot run here (a missing service, no network), say which one and why, and do not count it as
   passed.
