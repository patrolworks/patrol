---
name: improvement-triage
description: Use when choosing which improvement, if any, deserves a proposal.
metadata:
  project: patrol
  theme: improvement-triage
  version: 1.0.0
---

# Improvement triage

1. List the candidate problems the inputs actually show. Drop anything without a citation.
2. Score each candidate on three axes:
   - impact: how much a failure here costs the people who maintain the repository;
   - evidence: how directly the inputs prove the problem (a failing check beats a suspicion);
   - size: the smallest change that would prove the opinion wrong.
3. Prefer one small candidate with direct evidence over several large ones with none.
4. Reject a candidate that `proposals.md` already holds, in any state.
5. If every candidate is weak, propose nothing. `{"proposal": null}` is the honest answer and is never
   penalized.
