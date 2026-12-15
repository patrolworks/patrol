---
name: planning
description: Use when writing an implementation plan from an approved specification.
metadata:
  project: patrol
  theme: planning
  version: 1.0.0
---

# Planning

1. Read `spec.md` and `issue.md` in the input files the task names. Inspect the modules, interfaces, tests and
   dependencies it touches.
2. Write `plan.md` in the output directory the task names: a short technical solution, then one `### Task N:
   <name>` section per task, in
   dependency order. Each task lists the files it touches, the requirements it implements (`R1`, `R2` ...) and
   the test that
   proves it. Every requirement of the spec must appear in some task.
3. `"scope"` lists every path the build may touch, as globs relative to the repository root: `**` crosses
   directories,
   `*` does not. Example: `src/app/**`, `tests/test_login.py`. Anything else will be rejected. Keep it narrow.
4. CI, workflow and ownership files (`.github/**`, `CODEOWNERS`, `.gitattributes`, `.gitmodules`) are
   protected: if the
   change needs one, say so explicitly in the plan; an operator must allow it.
5. If the envelope has feedback, address every item and say how in the summary.
