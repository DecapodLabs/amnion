# Amnion

[![🦀 Decapod](https://img.shields.io/badge/🦀%20Decapod-v0.199.0-dc2626)](https://github.com/DecapodLabs/decapod)

Amnion is the human-facing terminal UI/UX for governed agent work: the quiet
place where Pincher execution becomes visible and Decapod evidence stays
legible. The primary unit is a governed intent, not a log stream.

The boundary is deliberate:

```text
Amnion   -> projects reconciled state, routes attention, sends receipt-backed human actions
Pincher  -> runs agent/provider/tool execution and emits `pincher.host.v1` runtime events
Decapod  -> owns sessions, todos, workspaces, approvals, validation, proofs,
            and promotion truth
```

Amnion does not run an agent loop, call a model provider, execute tools, apply
patches, persist governance state, or locally grant approval/proof. A local
Pincher event such as `ready` or `run.ready` remains an observation until both
validation and proof evidence are explicitly confirmed by Decapod. Missing,
stale, unavailable, malformed, unknown, and contradictory source data remain
visible as such.

## Install

```bash
# Installs the `amnion` CLI binary from crates.io (`amnion-ai` package)
cargo install amnion-ai
```

## Usage (v0.4.1)

```bash
# Live mode: reads persisted Pincher `pincher.host.v1` JSONL events + read-only Decapod enrichment
cargo run -- --repo .

# Connect to a running `pincher serve` HTTP endpoint (uses PINCHER_AUTH_TOKEN if set)
cargo run -- --repo . --pincher-url http://127.0.0.1:7700

# Connect via the Pincher CLI binary
cargo run -- --repo . --pincher-bin pincher

# Deterministic fixture/demo mode (13 representative contract states)
cargo run -- --fixture

# Headless JSON projection snapshot (includes `projections`, `inbox`, `selection_context`, and `inquisition`)
cargo run -- --json
cargo run -- --fixture --json

# Terminal Inquisition Lens (read-only Decapod Inquisition & SDLC enrichment)
cargo run -- inquisition --fixture --json
cargo run -- inquisition --fixture --degraded --json

# Multi-repo Portfolio Inbox, FleetDispute triage, zero-transcript handoffs & delivery approvals (#28)
cargo run -- --group decapod-group.toml
cargo run -- --scan ./workspace-repos
cargo run -- fleet --fixture --json

# Interactive Agent-PR Review Workbench & Pre-Merge Simulation Drawer (#29)
cargo run -- review --fixture --simulate --json

# Terminal Incident War-Room & Engineering Maturity Scorecard Monitor (#30)
cargo run -- warroom --fixture --capture-postmortem --json
cargo run -- scorecard --fixture --json
cargo run -- scorecard --group decapod-group.toml --json

# Evidence-anchored SDLC & closed-loop postmortem Decapod todo authoring
cargo run -- todo from-sdlc --kind ci_run --ref sdlc:ci/run-42 --commit-sha abcdef123456 --title "Fix failing CI check" --summary "Observed exit code 1" --dry-run --json
cargo run -- todo from-postmortem --file postmortem.json --dry-run --json

# Ticket-manager-agnostic intent intake & verified status mirroring (GitHub, Jira, Linear, GitLab, Shortcut, Manual)
cargo run -- intake normalize --provider github --file issue.json --json
cargo run -- intake submit --provider manual --title "Harden parser" --prompt "Add negative tests" --dry-run --json
cargo run -- intake mirror --provider github --file issue.json --state validated --todo-id feat_123 --commit-sha abcdef123456 --branch agent/work --receipt-id rcpt-1 --dry-run --json

# Monochrome / screen-reader friendly output (also honors NO_COLOR)
cargo run -- --monochrome
```

### Terminal controls

- `↑` / `↓` or `k` / `j`: move between governed intents (or inbox items / Inquisition SDLC signals when on Inbox / Inquisition tabs)
- `[` / `]`: move between portfolio attention inbox items, comparison citations, or Inquisition SDLC signals
- `1`–`0`, `i`, `I`, `W`, `!`, `S`, or `Tab` / `Shift-Tab`: switch progressive drill-down tabs
  (`1` Summary/Custody, `2` Conversation, `3` Workspace & Files, `4` Validation & Proofs, `5` Events/Raw, `6`/`i` Portfolio Inbox & Multi-Repo Fleet, `7`/`I` Terminal Inquisition Lens, `8`/`W` PR Review Workbench & Simulation Drawer, `9`/`!` Incident War-Room, `0`/`S` Maturity Scorecard)
- `s`: toggle Pre-Merge Simulation Drawer on tab `8` (PR Review Workbench)
- `a` / `f`: scoped delivery approval or per-repo todo fan-out on tab `6` (Inbox, requires `[MODE:GOV]`); `a` / `x` / `E`: receipt-backed PR review dispositions on tab `8` (Review, requires `[MODE:GOV]`)
- `N` / `P` / `B`: capture live postmortem note, preview `PostmortemHardeningPlan`, or confirm governed rollback admission (`[MODE:GOV]`) on tab `9` (War-Room)
- `t` / `w`: author a direct Decapod todo (`'t'`), or pre-populate a one-confirmation evidence-anchored SDLC todo when an Inquisition Lens signal is selected (`'t'`/`'w'`)
- `e`: ask / explain in `ReadOnly` mode with explicit `selection.context.v1` chip and user-editable scope (`Tab` switches prompt/scope fields)
- `m`: toggle `RequestMode` between `ReadOnly` (`[MODE:RO]`, default) and `GovernedChange` (`[MODE:GOV]`)
- `R` / `C`: re-anchor or clear the active selection context
- `Enter` or `d`: toggle expanded detail
- `v`: cycle `Quiet` → `Summary` → `Detailed` → `Debug`
- `n`: compose a contextual prompt (`ReadOnly`) or fresh governed intent (`GovernedChange`)
- `r`: optional conversation reply to an active run (requires `GovernedChange` mode)
- `c` / `p` / `u`: confirm cancel, pause, or resume a run (requires `GovernedChange` mode)
- `h` / `H`: optional handoff accept/reject (requires `GovernedChange` mode)
- `q` or `Esc`: quit (saves ephemeral UI preferences in `~/.cache/amnion/ui-state.json`)

Verbosity changes presentation only. Read-only mode locally blocks all mutating
actions; selection context (`selection.context.v1`) never grants authorization
or transfers raw source/secrets. Decision/run acknowledgements transition local
state only after verifying an exact authorized canonical `ActionReceiptAck` from
Decapod.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

Architecture decisions are recorded in
[`docs/adr/001-projection-first.md`](docs/adr/001-projection-first.md).
