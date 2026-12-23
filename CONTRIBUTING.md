# Contributing to AuToNoM

Contributions are welcome. These rules apply to people and coding assistants.

## Getting started
1. Fork the repository and clone your fork.
2. Install a current Rust toolchain ([rustup](https://rustup.rs)) and run
   `cargo test`. See the README for the Docker image.
3. Open a pull request against `main`. For a larger change, open an issue first.

Contributions are licensed under the [MIT License](./LICENSE).

## What will not be merged
- Anything that weakens the scope guard or lets a tool run outside `scope.txt`.
- DoS, mass scanning, credential brute-force or detection evasion features.
- Real target data, findings or flags, including in tests and examples.

## Reporting a security problem
If you can get past the scope guard, please do not post the details in a public
issue. Use "Report a vulnerability" on the repository's Security tab.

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
- Before merging: tests, `cargo fmt --check` and clippy pass, docs match the behaviour, and the diff has been
  read. Then delete the branch.

```sh
git switch main && git pull
git switch -c feat/<name>
# work, then:
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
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
- Changes to `src/scope.rs` need tests for what is refused, not only
  for what is allowed.
