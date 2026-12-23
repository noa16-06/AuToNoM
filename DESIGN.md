# autonome — System Design (v1)

Status: **draft for review** · 2026-12-23 · owner: noa

> autonome is the project name you chose. In this document it refers to a
> bug-bounty assistant that runs as a *pack on top of OpenCode*.

## 1. What this is & why

autonome takes the repetitive parts of bug-bounty recon off the operator and
turns confirmed findings into clean reports. It is **not** a new agent built
from scratch — it is a pack that runs on [OpenCode](https://opencode.ai), which
already provides the terminal UI, the agent loop, model selection, and a
permission system. autonome adds only the bug-bounty-specific layer: scoped
subagents, recon tooling, and report generation.

**Why build on OpenCode instead of from scratch:** rebuilding a terminal agent
(TUI + loop + model wiring + tool-calling) is months of work and not the
interesting part. OpenCode gives all of it, supports plain API keys (OpenRouter,
local models) with no subscription-OAuth entanglement, ships a Docker image, and
exposes exactly the extension points this needs — custom agents, MCP tools,
commands, and skills.

## 2. Goals

- Automate repetitive recon: subdomain enum → live-host detection → tech
  fingerprint → templated scanning.
- Cut scanner noise down to a short, honest, ranked candidate list.
- Produce reproducible reports from findings the operator has confirmed.
- Enforce scope and non-destructive behavior **at the tool level**, not only by
  prompt.
- Run entirely in Docker; model via OpenRouter or a local model.

## 3. Non-goals (v1)

_Added 2026-12-23:_ a workspace launcher (`autonome`) and a CTF mode were approved
after this draft; see `docs/superpowers/specs/2026-12-23-workspace-tui-design.md`.
CTF mode is the one exception to the exploitation anti-goal below.

- No general-purpose web app or GUI — the interface is OpenCode's TUI.
- No native workflow engine yet (see Approaches); workflows are commands +
  subagents.
- No continuous / scheduled monitoring yet.
- No automatic submission to bug-bounty platforms.

## 4. Anti-goals (never)

- No real exploitation, data exfiltration, lateral movement, credential
  brute-forcing, or DoS / load testing.
- No testing of out-of-scope assets, ever — a *discovered* host is not an
  *in-scope* host.
- No fabricated, inflated, or unverifiable findings in a report.
- No embedding of the operator's secrets or personal data in reports or
  outbound requests.

## 5. Constraints

- OpenCode **V2** config schema. Field names differ from V1 — verify against the
  installed `opencode --version` before finalizing config.
- Runs on Linux, in Docker.
- Model: **API-key providers only** (OpenRouter `sk-or-...`, or a local
  Ollama / LM Studio / vLLM endpoint). No Claude/ChatGPT subscription-OAuth engine.
- Recon tools run inside a container, never directly on the host.

## 6. Approaches considered

**A. Config-pack on OpenCode — CHOSEN for v1.**
autonome is agents + commands + skills + an MCP tool server. Workflows are a
`/recon` command that drives the recon→triage subagents. It is the smallest
thing that works; everything is declarative and easy to read and change; there
is no custom runtime to maintain. _Trade-off:_ no persistent cross-step state or
hard gating between stages — the primary agent sequences them by prompt, not by
a state machine.

**B. OpenCode plugin (TypeScript).**
A plugin using `ctx.tool`, `ctx.command`, and `ctx.session.create/prompt/wait`
to run a deterministic, stateful pipeline with explicit gates between stages.
More power (resumable multi-stage workflows, structured state) at the cost of
writing and maintaining TypeScript plugin code. _Deferred to v2_, adopted only
if the config-pack's sequencing proves too loose.

**C. Standalone orchestrator driving `opencode serve` over HTTP.**
We write our own program that calls OpenCode's server API. _Rejected:_ it
rebuilds the orchestration OpenCode already does and loses the TUI, for no
benefit at this stage.

## 7. The design (what gets built)

Directory layout (this repo):

```
AGENTS.md                         house rules, loaded by every agent
.opencode/
  agents/{bughunter,recon,triage,reporter}.md
  commands/recon.md               /recon <target> entry point
  skills/                         methodology playbooks (added incrementally)
engagements/<target>/             per-target working area
  scope.txt                       operator-authored authorized scope + rules
  raw/                            unmodified tool output
  findings/candidates.md          triaged, ranked candidates
  reports/<slug>.md               final reports
```

Agents (OpenCode subagents, permission-scoped):

| Agent | Mode | Does | Must not |
|-------|------|------|----------|
| **bughunter** | primary | Point of contact; confirms scope; delegates | Scan or exploit directly |
| **recon** | subagent | Read-only discovery via recon MCP tools → `raw/` | Verify, exploit, touch out-of-scope hosts |
| **triage** | subagent | Dedupe, rank, minimal in-scope verification → `candidates.md` | Inflate severity, exploit |
| **reporter** | subagent | One report per *confirmed* finding, from folder evidence only | Invent details |

**Scope guard (defense in depth):** (1) the AGENTS.md rule, (2) a `scope_check`
function inside the recon MCP server that refuses targets not matching
`scope.txt`, and (3) per-agent OpenCode permission rules restricting shell / edit
/ tools. A prompt alone is not trusted to hold scope.

## 8. Left to the builder (next steps — NOT in this "basic setup")

- The recon **MCP server** (Docker): wraps subfinder / httpx / nuclei / ffuf (or
  chosen equivalents), exposes `recon_*` tools plus `scope_check`, and parses
  output into structured files. This is the main code to write next.
- A `Dockerfile` / compose that runs OpenCode + the tool server with
  `engagements/` mounted.
- Methodology **skills** under `.opencode/skills/`.
- Choosing and pinning exact tool versions and nuclei template sets.
- Local verification against a deliberately-vulnerable lab target (e.g. OWASP
  Juice Shop) — never a real program during development.
