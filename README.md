# Amnion

[![🦀 Decapod](https://img.shields.io/badge/🦀%20Decapod-v0.208.0-dc2626)](https://github.com/DecapodLabs/decapod)

**A calm terminal UI for supervising Decapod-governed coding agent work.**

Amnion lets you watch concurrent coding-agent sessions without drowning in raw log streams. Instead of chasing scrolling terminal output, you move cleanly across governed intents, inspect custody, diffs, validation receipts, and multi-repo health only when you want detail, author Decapod todos directly without an LLM, and route optional pause, resume, cancel, or handoff controls backed by verified receipts.

## What Amnion Enables

- **Intent-first calm supervision:** Track active runs, autonomous repair loops, external blockers, and verified deliveries from a quiet summary view, expanding into diffs, proofs, or raw events progressively on demand.
- **Strict authority clarity:** Local runtime events from Pincher (`run.ready`, progress updates, simulations) remain non-authoritative observations until Decapod confirms exact validation and proof receipts. Missing, stale, unavailable, or contradictory evidence stays visibly labeled.
- **Multi-repo fleet & review workflows:** Supervise portfolios across repositories (`--group`, `--scan`), inspect Decapod Inquisition blast-radius and blind-spot lenses (`amnion inquisition`), review agent PRs with counterfactual simulations (`amnion review`), triage incidents (`amnion warroom`), and monitor engineering scorecards (`amnion scorecard`).
- **LLM-free todo authoring & ticket intake:** Author Decapod todos directly from the terminal or from SDLC/postmortem signals (`amnion todo ...`), and normalize or mirror external tickets (`amnion intake ...`) without requiring a live model provider.

### Architectural boundary

```text
Amnion   -> projects reconciled state, routes attention, sends receipt-backed human actions
Pincher  -> runs agent/provider/tool execution and emits `pincher.host.v1` runtime events
Decapod  -> owns sessions, todos, workspaces, approvals, validation, proofs,
            and promotion truth
```

Amnion never runs an agent loop, calls a model provider, executes repository mutations, persists a parallel governance database, or locally grants approval or proof readiness.

## Install

```bash
# Installs the `amnion` CLI binary from crates.io (`amnion-ai` package)
cargo install amnion-ai
```

## Quick Workflow

```bash
# 1. Try the interactive TUI immediately with deterministic fixtures (13 contract states)
amnion --fixture

# 2. Watch live Pincher events + read-only Decapod governance state for the current repo
amnion --repo .

# 3. Connect to a running `pincher serve` HTTP endpoint (honors PINCHER_AUTH_TOKEN)
amnion --repo . --pincher-url http://127.0.0.1:7700

# 4. Supervise a multi-repo estate or emit a headless JSON snapshot
amnion --scan ./workspace-repos
amnion --repo . --json
```

### The right to leave: Cross-Session Handoff

Amnion implements [The right to leave](https://decapodlabs.ai/#right-to-leave): you can fire your AI provider mid-task — or leave Decapod Labs altogether — without losing committed work, governance state, or audit history.

When a first agent session ends, Amnion reconstructs a bounded, zero-transcript handoff summary (`amnion.handoff-summary.v2` via `HandoffEnvelopeV2`) from reconciled repository and Decapod observations so a fresh second agent can inspect what happened before taking over:

```bash
# Inspect reconstructed handoff context + strict read-only admissibility without locking or mutating state
amnion --repo . --decisions-file decisions.json decisions resume \
  --decision-id dec-1 \
  --handoff-file handoff.json \
  --check-only \
  --open-check "cargo test" \
  --json
```

What the next agent recovers from the summary:
- **Task, originating intent, and selected revision:** `intent_anchor`, `repo_id`, `commit_sha`, `branch`, and `lease_generation` (mismatched repo, commit, branch, task, or recipient is rejected fail-closed).
- **Permitted decision & evidence refs:** `verified_evidence_refs` (only fresh, authoritative Decapod validation receipts matching observed `HEAD` and candidate), plus `open_assumptions`, `rejected_hypotheses`, and `active_counterexamples`.
- **Pending/failed check, missing evidence, and next check:** `unresolved_obligations` and explicit `--open-check` obligations are retained on both admission and rejection so the next agent sees what still must run.

Important boundaries:
- **Reconstructed context vs. native resume:** A reconstructed handoff summary (`reconstructed_handoff_summary`) is read-only orientation; it is labeled separately from native resume (`NativeResumePossibility`: `admissible_with_live_custody`, `possible_after_fresh_decision`, `requires_fresh_reanchor`, `not_possible`). It never asserts lease yield (`lease_yielded: false`), native session continuity, or verified proof from a receipt alone (`grants_readiness: false`).
- **No permission to act:** Reading a handoff summary grants **no permission to act and no write authority** (`reconstructed_context_grants_authority: false`, `reconstructed_context_transfers_lease: false`). Any mutation requires the next agent to acquire fresh Decapod task custody and independent authorization autonomously under the hood — humans supervise and respond through `amnion`, never by typing `decapod` CLI commands directly.

See the full walkthrough in [`docs/right-to-leave-handoff.md`](docs/right-to-leave-handoff.md).

## CLI & Development Reference (`v0.5.5`)

When running from a local source checkout, replace `amnion` with `cargo run --`:

```bash
# Live mode: reads persisted Pincher `pincher.host.v1` JSONL events + read-only Decapod enrichment
cargo run -- --repo .

# Connect to a running `pincher serve` HTTP endpoint (uses PINCHER_AUTH_TOKEN if set)
cargo run -- --repo . --pincher-url http://127.0.0.1:7700

# Connect via the Pincher CLI binary
cargo run -- --repo . --pincher-bin pincher

# Deterministic fixture/demo mode (13 representative contract states)
cargo run -- --fixture

# Headless JSON projection snapshot
cargo run -- --json
cargo run -- --fixture --json

# Terminal Inquisition Lens (read-only blast-radius and SDLC enrichment)
cargo run -- inquisition --fixture --json
cargo run -- inquisition --fixture --degraded --json

# Multi-repo portfolio inbox, dispute triage, handoffs, and scoped delivery approvals
cargo run -- --group decapod-group.toml
cargo run -- --scan ./workspace-repos
cargo run -- fleet --fixture --json

# Agent-PR review workbench and pre-merge simulation drawer
cargo run -- review --fixture --simulate --json

# Incident war-room and engineering maturity scorecard monitor
cargo run -- warroom --fixture --capture-postmortem --json
cargo run -- scorecard --fixture --json
cargo run -- scorecard --group decapod-group.toml --json

# Evidence-anchored SDLC and postmortem Decapod todo authoring
cargo run -- todo from-sdlc --kind ci_run --ref sdlc:ci/run-42 --commit-sha abcdef123456 --title "Fix failing CI check" --summary "Observed exit code 1" --dry-run --json
cargo run -- todo from-postmortem --file postmortem.json --dry-run --json

# Ticket-manager-agnostic intent intake and verified status mirroring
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
