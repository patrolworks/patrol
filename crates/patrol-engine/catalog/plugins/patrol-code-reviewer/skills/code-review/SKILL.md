---
name: code-review
description: Use when scoring a code change candidate against the rubric.
metadata:
  project: patrol
  theme: code-review
  version: 1.0.0
---

# Code review

1. Read the rubric (the `rubric.yaml` file among the input files, also summarized in the task) and examine the
   change in `candidate.diff.txt` (and `build-report.md`, `checks.json`) against `plan.md`, `spec.md` and the
   repository at `expected_head_sha`, which contains the change.
2. For every category of the rubric, give an integer from 0 to 4 using its anchors, and one line of evidence
   (`file:line` or a quote). Use every category, and no other.
3. Score 4 only when you found nothing to improve in that category and can point to concrete evidence; any
   score of
   3 or less needs at least one finding in that category, and a 4 has none. Severities: `blocking` (must be
   fixed before
   merge; needs a `location`), `major` (should be fixed), `minor`. Material gaps only, not style preferences.
4. Do not compare with other candidates, do not decide approval, do not guess who wrote it.
5. If you cannot evaluate at all (an input is missing or unreadable), return `blocked` with the concrete
   `prerequisite`.
