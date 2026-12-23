# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Follow [`CONTRIBUTING.md`](./CONTRIBUTING.md) for all changes: a branch per change, frequent commits and pushes, pull requests into `main`.

An OpenCode pack for bug-bounty recon. `DESIGN.md` is the design; `AGENTS.md` holds the rules the pack's agents follow.

- Tests: `go test ./...`. Lint: `gofmt -l . && go vet ./...`
- Image: `docker build -t autonome-recon -f docker/Dockerfile .`
- One Go module, one binary (`autonome`). `internal/scope` is the scope guard and must fail closed; `internal/recon` wraps subfinder, httpx, katana, nmap, nuclei and ffuf; `internal/mcp` speaks JSON-RPC over stdio (`autonome mcp`, run inside the image).
- `internal/cli` and `internal/tui` are the commands and the workspace screen. `scope.txt` `type:` picks the agent; `ctf` is the only type that may exploit.
- `.opencode/` uses the OpenCode V2 config format, where the last matching permission rule wins.
