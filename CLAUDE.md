# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Follow [`CONTRIBUTING.md`](./CONTRIBUTING.md) for all changes: a branch per change, frequent commits and pushes, pull requests into `main`.

An OpenCode pack for bug-bounty recon. `DESIGN.md` is the design; `AGENTS.md` holds the rules the pack's agents follow.

- Tests: `cargo test`. Lint: `cargo fmt --check && cargo clippy --all-targets -- -D warnings`
- Image: `docker build -t autonom-recon -f docker/Dockerfile .`
- One Rust crate, one binary (`autonom`). `src/scope.rs` is the scope guard and must fail closed; `src/recon.rs` wraps subfinder, httpx, nuclei and ffuf; `src/mcp.rs` speaks JSON-RPC over stdio (`autonom mcp`, run inside the image).
- `src/cli.rs` and `src/tui.rs` are the commands and the workspace screen. `scope.txt` `type:` picks the agent; `ctf` is the only type that may exploit.
- `.opencode/` uses the OpenCode V2 config format, where the last matching permission rule wins.
