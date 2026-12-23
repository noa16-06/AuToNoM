# Workspace TUI (`autonome`) — design, approved 2026-12-23

_Later the same day the whole codebase was ported from Python to Rust; the
approach notes below describe the first version._

**Intent:** one front door to OpenCode where each bug bounty or CTF is a separate
workspace, so targets do not get mixed up.

**Goals:** list, create, edit and open workspaces; animated red ASCII logo;
resume each workspace's own OpenCode session. **Non-goals:** deleting workspaces,
replacing OpenCode's chat UI. **Anti-goals:** marking a target authorized
without the operator typing it; loosening bug bounty rules.

**Rules:** `type: ctf` workspaces may exploit their listed lab targets, with every
shell command approved by the operator. `type: bounty` is unchanged.

**Approaches:** (a) Python stdlib curses launcher, no installs — chosen, matches
`recon_server`; (b) a TUI library such as Textual, nicer widgets but adds a
dependency; (c) an OpenCode TUI plugin, integrated but tied to its plugin API.
