# AuToNoM

```text
     .        ·           .              ·          .
  ·      ███   ██   ██ ███████  █████  ██   ██  █████  ██   ██
        ██ ██  ██   ██   ███   ██   ██ ███  ██ ██   ██ ███ ███
   .   ███████ ██   ██   ███   ██   ██ ██ █ ██ ██   ██ ██ █ ██   ·
       ██   ██ ██   ██   ███   ██   ██ ██  ███ ██   ██ ██   ██
  ·    ██   ██  █████    ███    █████  ██   ██  █████  ██   ██     .
     ░▒▓████████████████████████████████████████████████████▓▒░
        .        [ scope first · recon · triage · report ]     ·
```

An autonomous **bug-bounty recon & reporting assistant** that runs as a pack on
top of [OpenCode](https://opencode.ai). It takes the repetitive parts of recon
off your plate and turns confirmed findings into clean reports — while staying
strictly in scope and non-destructive.

- **What it does:** discover assets → cut scanner noise → report. No real
  exploitation.
- **How:** OpenCode provides the TUI, agent loop, and model (OpenRouter or a
  local model, plain API keys). AuToNoM adds scoped subagents, recon tools (in
  Docker), and report generation.

See [`DESIGN.md`](./DESIGN.md) for the system design and [`AGENTS.md`](./AGENTS.md)
for the rules every agent follows.

> ⚠️ **Only test assets you are authorized to test.** AuToNoM refuses to act
> outside the scope you declare in `engagements/<target>/scope.txt`.

## Status

Early build: agents, the scope-guarded recon MCP server and its container.
Methodology skills are not written yet, and OpenCode itself still runs on the
host (only the recon tools are containerized).

## Setup

```sh
docker build -t autonom-recon -f docker/Dockerfile .
mkdir -p engagements/<target>
cp engagements/scope.example.txt engagements/<target>/scope.txt   # then edit it
./bin/autonom                                                     # workspace screen
```

You need a Rust toolchain ([rustup](https://rustup.rs)); `bin/autonom` builds on
first use. Link it once with `ln -s "$PWD/bin/autonom" ~/.local/bin/autonom`, then:

```text
autonom                 open the workspace screen
autonom list            show workspaces and their status
autonom new <name>      create a workspace
autonom open <name>     open it in OpenCode
autonom edit <name>     edit its scope.txt
```

For your API key and model, `cp .env.example .env && chmod 600 .env`, then fill
it in. `autonom` reads it when opening a workspace. Agents may not read the file,
but shell commands they run inherit the key, so check commands before approving.

In the screen, `n` creates a workspace (the two `mkdir`/`cp` lines above are only
needed if you do it by hand) and Enter opens it in OpenCode. A `bounty` workspace
starts the `bughunter` agent (type `/recon <name>`); a `ctf` workspace starts the
`ctf` agent, which may exploit the listed lab targets. Never run CTF work with
`--auto` or "always allow" for shell commands: your approval is the only check
there.

Tests: `cargo test`

## What the scope guard does not cover

- `notes:` in `scope.txt` is free text. It is shown to the agent, not enforced,
  including path restrictions; `recon_scan` and `recon_fuzz` ask you first.
- Scope is checked by name. An in-scope hostname is not re-checked against the
  IP address it resolves to.
- It guards the `recon_*` tools only, not shell or web fetch, which the agent
  permissions restrict separately.

## Contributing and license

See [`CONTRIBUTING.md`](./CONTRIBUTING.md). Released under the [MIT License](./LICENSE).
Use it only on systems you are authorized to test.
