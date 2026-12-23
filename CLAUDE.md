# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Follow [`CONTRIBUTING.md`](./CONTRIBUTING.md) for all changes: a branch per change, frequent commits and pushes, pull requests into `main`.

An OpenCode pack for bug-bounty recon. `DESIGN.md` is the design; `AGENTS.md` holds the rules the pack's agents follow.

- Tests: `python3 -m unittest discover -s tests -t .`
- Image: `docker build -t autonom-recon -f docker/Dockerfile .`
- `recon_server/` is a stdlib-only MCP server. `scope.py` is the scope guard and must fail closed; `tools.py` wraps subfinder, httpx, nuclei and ffuf; `server.py` speaks JSON-RPC over stdio.
- `autonom/` is the curses workspace screen (`bin/autonom`). `scope.txt` `type:` picks the agent; `ctf` is the only type that may exploit.
- `.opencode/` uses the OpenCode V2 config format, where the last matching permission rule wins.
