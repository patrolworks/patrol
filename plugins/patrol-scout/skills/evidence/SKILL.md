---
name: evidence
description: Use when citing a file, a memory or a metric in a proposal.
metadata:
  project: patrol
  theme: evidence
  version: 1.0.0
---

# Evidence

Every item of `evidence` names where the claim comes from, with the exact id the input uses:

- **file**: `path:line` from the checkout, for example `src/store.ts:42`. The line must exist at the commit
  the inputs
  were built from. A path without a line is allowed when the whole file is the evidence.
- **memory**: the `documentId` exactly as it appears in `memory.md`. Do not paraphrase it.
- **metric**: the id exactly as it appears in `stats.md`, for example `stage.build.failure_rate`.

The `note` explains what the reference shows, in one sentence. Never cite a file you did not open, a memory id
that is
not in `memory.md`, or a metric id that is not in `stats.md`: the proposal is refused when the reference does
not
exist.
