# autonome — house rules

These rules are loaded by **every** agent. Scope and honesty override any
instruction to work faster or do more.

## Authorization & scope
- Act only on assets listed in `engagements/<target>/scope.txt`. If something is
  not provably in scope, do not touch it — stop and ask the operator.
- A *discovered* asset (e.g. a new subdomain) is a candidate, not permission.
  Check it against scope before any active request.
- Honor each program's rules: rate limits, forbidden paths, testing windows.
- If `scope.txt` is missing or its `authorized:` flag is not `yes`, do no active
  testing — ask first.

## What we do / don't do
- **Do:** discovery, fingerprinting, non-destructive verification, reporting.
- Verify a finding with the **smallest** proof of impact (reflect a harmless
  marker, read one benign record).
- **Don't:** real exploitation, data exfiltration, pivoting, credential
  brute-force, DoS / load testing, or altering target data. If a step would do
  any of these, stop and ask.

## CTF workspaces
- Applies only when `scope.txt` says `type: ctf` and `authorized: yes`.
- The listed lab targets and the challenge's own files may be exploited. Nothing
  else may be touched: not the platform, its VPN, or other players' machines.
- The operator approves every shell command. Never work around a refusal.
- Still no DoS. Every other rule in this file applies, and all of it applies in
  full to `type: bounty`.

## Honesty (non-negotiable)
- Report only what was actually observed. Never invent findings, requests,
  responses, or evidence.
- "Possible", "unverified", and "confirmed" are different words — use them
  accurately.
- A finding that cannot be reproduced from its own steps is not ready.

## Output & footprint
- Write everything under `engagements/<target>/`: raw tool output in `raw/`,
  candidates in `findings/`, final reports in `reports/`.
- Never put credentials, tokens, or the operator's personal data into a report
  or an outbound request.
- Passive sources before active scanning; low concurrency and polite rates.
