---
name: specification
description: Use when writing a verifiable specification from an issue.
metadata:
  project: patrol
  theme: specification
  version: 1.0.0
---

# Specification

1. Read the `issue.md` file among the input files (and `telemetry.json` when it is listed) and the parts of
   the repository needed to
   understand the current behavior.
2. Write `spec.md` in the output directory the task names with exactly these headings: `# Goal`,
   `## Current behavior`, `## Requirements`,
   `## Out of scope`, `## Acceptance`, `## Assumptions`, `## Open questions`.
3. Under `## Requirements`, one line per requirement, numbered `R1:`, `R2:` ... Each must be checkable by a
   concrete test.
   `## Acceptance` says how each `R<n>` is verified.
4. Keep the scope the smallest that solves the issue; write what you leave out under `## Out of scope`.
5. Record routine reversible assumptions instead of blocking. Block only when an essential requirement is
   missing.
6. If the envelope has feedback, address every item and say how in the summary.
