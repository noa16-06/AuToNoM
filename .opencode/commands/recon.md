---
description: Run the recon → triage pipeline against an in-scope target.
agent: bughunter
---
Start a recon engagement for: $ARGUMENTS

1. Ensure `engagements/$ARGUMENTS/scope.txt` exists and its `authorized:` flag is
   `yes`. If not, stop and ask me for the authorized scope and program rules,
   write them to that file, and wait for my confirmation before any active request.
2. Delegate discovery to the `recon` subagent; wait for it to finish.
3. Delegate the raw output to the `triage` subagent to dedupe, drop false
   positives, and rank candidates.
4. Show me the ranked candidates from
   `engagements/$ARGUMENTS/findings/candidates.md`. Do NOT write any report until
   I confirm a finding is real.

Follow AGENTS.md throughout. Never touch anything that is not in scope.
