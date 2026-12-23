# Development rules

How work on this repository is done, by people and by coding assistants.

## Branches
- `main` always works. Do not commit to it directly.
- One branch per change, started from an up-to-date `main`:
  `feat/<name>`, `fix/<name>`, `docs/<name>` or `chore/<name>`.
- Keep a branch to one topic.

## Commits
- Commit every working step, and before any risky change (refactor, dependency
  or tool upgrade, mass edit), so there is always a state to go back to.
- Push after committing, so the work also exists outside this machine.
- Message: a short imperative summary; explain why in the body if it is not
  obvious. Mark unfinished work `wip:`.

## Pull requests
- Every change reaches `main` through a pull request.
- Before merging: tests pass, docs match the behaviour, and the diff has been
  read. Then delete the branch.

```sh
git switch main && git pull
git switch -c feat/<name>
# work, then:
python3 -m unittest discover -s tests -t .
git add -p && git commit
git push -u origin HEAD
gh pr create
```

## Never commit
- Anything under `engagements/` except `scope.example.txt`: program details,
  flags and unreported findings stay local. Do not `git add -f` them.
- API keys, tokens or passwords. If one is pushed, revoke it first; deleting
  the commit is not enough.

## Tests
- New behaviour and bug fixes come with a test.
- Changes to `recon_server/scope.py` need tests for what is refused, not only
  for what is allowed.
