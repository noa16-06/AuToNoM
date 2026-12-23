# autonome

```text
     .        ·           .              ·          .
  ·      ███   ██   ██ ███████  █████  ██   ██  █████  ██   ██  ███████
        ██ ██  ██   ██   ███   ██   ██ ███  ██ ██   ██ ███ ███  ██
   .   ███████ ██   ██   ███   ██   ██ ██ █ ██ ██   ██ ██ █ ██  █████     ·
       ██   ██ ██   ██   ███   ██   ██ ██  ███ ██   ██ ██   ██  ██
  ·    ██   ██  █████    ███    █████  ██   ██  █████  ██   ██  ███████     .
     ░▒▓█████████████████████████████████████████████████████████████▓▒░
        .        [ scope first · recon · triage · report ]     ·
```

An autonomous **bug-bounty recon & reporting assistant** that runs as a pack on
top of [OpenCode](https://opencode.ai). It takes the repetitive parts of recon
off your plate and turns confirmed findings into clean reports — while staying
strictly in scope and non-destructive.

- **What it does:** discover assets → cut scanner noise → report. No real
  exploitation.
- **How:** OpenCode provides the TUI, agent loop, and model (OpenRouter or a
  local model, plain API keys). autonome adds scoped subagents, recon tools (in
  Docker), and report generation.

See [`DESIGN.md`](./DESIGN.md) for the system design and [`AGENTS.md`](./AGENTS.md)
for the rules every agent follows.

> ⚠️ **Only test assets you are authorized to test.** autonome refuses to act
> outside the scope you declare in `engagements/<target>/scope.txt`.

## Status

Early build: agents, the scope-guarded recon MCP server and its container.
Methodology skills are not written yet, and OpenCode itself still runs on the
host (only the recon tools are containerized).

## How it works

```mermaid
flowchart TD
    you([You]) --> autonome["autonome<br>workspace screen and commands"]
    autonome -->|one session per workspace| opencode["OpenCode (host)<br>TUI, agent loop, model"]
    opencode --> agents["Agents<br>bughunter, recon, triage, reporter, ctf"]
    agents -->|MCP over stdio| server["autonome mcp (container)<br>recon_* tools"]
    server --> guard{"scope guard<br>reads scope.txt"}
    guard -->|allowed| tools["subfinder, httpx, katana, nmap,<br>nuclei, ffuf"]
    guard -->|refused| stop([nothing runs])
    tools --> raw[("engagements/&lt;target&gt;/raw/")]
```

One Go binary does two jobs: on the host it is the launcher (`autonome`), and
inside the container it is the recon server (`autonome mcp`). `opencode.json`
tells OpenCode to start that server through `bin/recon-server`.

A bug-bounty run started with `/recon <name>` goes like this:

1. `bughunter` confirms the scope.
2. `recon` discovers subdomains and live hosts, scans them, and saves the output
   to `raw/`.
3. `triage` removes duplicates and false positives and writes a ranked
   `findings/candidates.md`.
4. You decide which findings are real.
5. `reporter` writes one report per confirmed finding into `reports/`.

## Folder structure

```text
autonome/
├── AGENTS.md                  rules every agent loads
├── CLAUDE.md                  guidance for Claude Code when editing this repo
├── CONTRIBUTING.md            branch, commit and pull request rules
├── DESIGN.md                  system design
├── LICENSE                    MIT
├── go.mod, go.sum             the Go module (depends on tcell)
├── opencode.json              registers the recon server, global permissions
├── .env.example               template for API keys and model
│
├── .opencode/
│   ├── agents/                bughunter, recon, triage, reporter, ctf
│   └── commands/recon.md      the /recon <target> command
│
├── bin/
│   ├── autonome               builds if needed, then runs the launcher
│   └── recon-server           starts the recon server container
│
├── docker/Dockerfile          pinned recon tools plus the autonome binary
│
├── cmd/autonome/main.go       entry point
│
├── internal/                  each package keeps its tests beside it
│   ├── cli/                   subcommands: list, new, open, edit, mcp
│   ├── tui/                   workspace screen, new-workspace form, logo
│   ├── workspaces/            lists, describes and creates engagement folders
│   ├── opencode/              creates or resumes a workspace's session
│   ├── envfile/               reads the supported settings from .env
│   ├── scope/                 the scope guard
│   ├── recon/                 wraps the recon tools;
│   │                          wordlist.txt is built into the binary
│   └── mcp/                   JSON-RPC server over stdio
│
├── docs/superpowers/specs/    design notes for individual features
├── .github/workflows/         CI: format, vet and tests
│
└── engagements/               your work; git-ignored except the template
    ├── scope.example.txt      scope template
    └── <target>/
        ├── scope.txt          what may be tested
        ├── .session           saved OpenCode session id and agent
        ├── raw/               unmodified tool output
        ├── findings/          triaged candidates and notes
        └── reports/           final reports
```

## Requirements

| Tool | Used for |
|------|----------|
| [Go](https://go.dev/dl/) 1.26 or newer | building `autonome` |
| [Docker](https://docs.docker.com/get-docker/) | running the recon tools |
| [OpenCode](https://opencode.ai) | the agents, on your `PATH` as `opencode` |
| A model | an API key for a hosted provider, or a local model |

## Setup

```sh
docker build -t autonome-recon -f docker/Dockerfile .
mkdir -p engagements/<target>
cp engagements/scope.example.txt engagements/<target>/scope.txt   # then edit it
./bin/autonome                                                    # workspace screen
```

`bin/autonome` builds the binary into `build/` and runs it. Link it once with `ln -s "$PWD/bin/autonome" ~/.local/bin/autonome`, then:

```text
autonome                 open the workspace screen
autonome list            show workspaces and their status
autonome new <name>      create a workspace
autonome open <name>     open it in OpenCode
autonome edit <name>     edit its scope.txt
```

For your API key and model, `cp .env.example .env && chmod 600 .env`, then fill
it in. `autonome` reads it when opening a workspace. Agents may not read the file,
but shell commands they run inherit the key, so check commands before approving.

In the screen, `n` creates a workspace (the two `mkdir`/`cp` lines above are only
needed if you do it by hand) and Enter opens it in OpenCode. A `bounty` workspace
starts the `bughunter` agent (type `/recon <name>`); a `ctf` workspace starts the
`ctf` agent, which may exploit the listed lab targets. Never run CTF work with
`--auto` or "always allow" for shell commands: your approval is the only check
there.

## Technical reference

### scope.txt

One `key: value` per line. A `#` at the start of a line or after a space begins a
comment.

| Key | Values | If left out |
|-----|--------|-------------|
| `type` | `bounty` or `ctf` | `bounty` |
| `program` | program name or URL | informational only |
| `authorized` | `yes` allows work; anything else does not | not authorized |
| `allow` | host, `*.domain`, IP or CIDR range; repeatable | nothing is in scope |
| `deny` | same forms; repeatable | nothing is denied |
| `rate_limit` | such as `5 req/s` or `120 req/min` | 5 req/s |
| `hours` | `any` or a UTC window such as `02:00-06:00 UTC` | `any` |
| `notes` | free text; repeated lines are joined | empty |

How matching works:

- `deny` wins over `allow`.
- `allow: *.example.com` covers subdomains but not `example.com` itself. List the
  apex separately if it is in scope. `deny: *.example.com` covers both.
- A CIDR range matches targets given as IP addresses, not hostnames.
- Rates above 50 req/s are lowered to 50; rates below 1 req/s are rejected.

The guard fails closed: an unknown key, a repeated setting, a URL path on an
`allow` or `deny` line, or a value it cannot parse rejects the whole file. In
targets it also refuses embedded credentials, schemes other than `http` and
`https`, and numeric spellings of IPv4 addresses such as `127.1`.

### Recon tools

Agents see these as `recon_scope_check`, `recon_subdomains` and so on. Each call
reads `scope.txt` again, so an edit applies to the next call.

| Tool | Runs | What it does |
|------|------|--------------|
| `scope_check` | nothing | says whether a host or URL is allowed; sends no traffic |
| `subdomains` | subfinder | passive enumeration; needs a wildcard `allow` line covering the domain |
| `probe` | httpx | finds live hosts and their tech, up to 200 per call |
| `scan` | nuclei | template scan of one host over HTTP |
| `fuzz` | ffuf | tries common paths at the root of one host with GET |
| `crawl` | katana | follows links, `robots.txt` and paths named in JavaScript on one site |
| `ports` | nmap | TCP connect scan of the 1000 most common ports of one host |

- `scan`, `fuzz` and `crawl` use the scheme, host and port of the URL and drop its path.
- `scan` runs `low` to `critical` unless you pass `severity`. It excludes the
  `dos`, `fuzz`, `intrusive`, `bruteforce`, `default-login`, `osint` and `oast`
  template tags, and turns off redirects and out-of-band callbacks.
- `crawl` stays on that exact scheme, host and port. It sends GET requests only,
  submits no forms, and skips links that look like logout or delete. Links it did
  not follow are listed in the result. It visits about 500 pages at most.
- `ports` refuses to report "no open ports" when nmap could not resolve the host.
  `usual_service` is what normally runs on that port, not a detection.
- Every tool except `scope_check` and `subdomains` obeys `hours` and the rate
  limit. A run stops after 30 minutes, or sooner if the testing window closes.
- Output is saved to `raw/<tool>-<timestamp>.jsonl` (`.xml` for nmap). The agent
  gets at most 100 results per call; the file keeps all of them.

### Agents and permissions

| Agent | Role | Recon tools | Shell |
|-------|------|-------------|-------|
| `bughunter` | plans and delegates (bounty) | `scope_check` only | asks |
| `recon` | discovery | allowed; `scan`, `fuzz`, `crawl` and `ports` ask | denied |
| `triage` | ranks candidates | ask | denied |
| `reporter` | writes reports | denied | denied |
| `ctf` | solves CTF labs | allowed; `scan`, `fuzz`, `crawl` and `ports` ask | asks |

The permissions live in each file under `.opencode/agents/`. They use the
OpenCode V2 format, where the **last** matching rule wins, so broad rules come
first and exceptions after. `opencode.json` also denies reading `*.env` and asks
before `recon_scan`, `recon_fuzz`, `recon_crawl`, `recon_ports` or an edit to
`scope.txt`.

### Opening a workspace

`autonome open <name>` refuses unless `scope.txt` is valid and authorized. It then
resumes the session stored in `.session`, or creates one with the agent for the
workspace type and tells it which folder to work in, without starting a model
turn.

`.env` accepts `OPENCODE_API_KEY`, `OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY`,
`OPENAI_API_KEY` and `AUTONOME_MODEL` (as `provider/model`); other names are
ignored. Variables already set in your shell take priority. When `.env` sets
anything, OpenCode starts with `--standalone` so it can see those values.

### Container

`docker/Dockerfile` is a multi-stage build: subfinder, httpx, katana,
nuclei, ffuf and the nuclei templates at pinned versions, plus `autonome` and
Debian's nmap, on Debian slim.
`bin/recon-server` runs it as your user with all capabilities dropped and
`no-new-privileges`, and mounts only `engagements/`. Rebuild the image after
changing the Go code or a tool version.

## Development

```sh
go test ./...
gofmt -l .
go vet ./...
```

## What the scope guard does not cover

- `notes:` in `scope.txt` is free text. It is shown to the agent, not enforced,
  including path restrictions and bans on port scanning; `recon_scan`,
  `recon_fuzz`, `recon_crawl` and `recon_ports` ask you first.
- Scope is checked by name. An in-scope hostname is not re-checked against the
  IP address it resolves to. This matters most for `recon_ports`: the address may
  belong to a CDN or hosting provider, so check before you approve.
- It guards the `recon_*` tools only, not shell or web fetch, which the agent
  permissions restrict separately.

## Contributing and license

See [`CONTRIBUTING.md`](./CONTRIBUTING.md). Released under the [MIT License](./LICENSE).
Use it only on systems you are authorized to test.
