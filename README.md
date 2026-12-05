# Amnion

[![🦀 Decapod](https://img.shields.io/badge/🦀%20Decapod-v0.171.0-dc2626)](https://github.com/DecapodLabs/decapod)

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

## Usage (v0.3.0)

```bash
# Live mode: reads persisted Pincher `pincher.host.v1` JSONL events + read-only Decapod enrichment
cargo run -- --repo .

# Connect to a running `pincher serve` HTTP endpoint (uses PINCHER_AUTH_TOKEN if set)
cargo run -- --repo . --pincher-url http://127.0.0.1:7700

# Connect via the Pincher CLI binary
cargo run -- --repo . --pincher-bin pincher

# Deterministic fixture/demo mode (13 representative contract states)
cargo run -- --fixture

# Headless JSON projection snapshot (includes `projections`, `inbox`, and `selection_context`)
cargo run -- --json
cargo run -- --fixture --json

# Monochrome / screen-reader friendly output (also honors NO_COLOR)
cargo run -- --monochrome
```

### Terminal controls

- `↑` / `↓` or `k` / `j`: move between governed intents (or inbox items when on the Inbox tab)
- `[` / `]`: move between portfolio attention inbox items
- `1`–`6`, `i`, or `Tab` / `Shift-Tab`: switch progressive drill-down tabs
  (`1` Summary/Custody, `2` Conversation, `3` Workspace & Files, `4` Validation & Proofs, `5` Events/Raw, `6`/`i` Portfolio Inbox)
- `e`: ask / explain in `ReadOnly` mode with explicit `selection.context.v1` chip and user-editable scope (`Tab` switches prompt/scope fields)
- `m`: toggle `RequestMode` between `ReadOnly` (`[MODE:RO]`, default) and `GovernedChange` (`[MODE:GOV]`)
- `R` / `C`: re-anchor or clear the active selection context
- `Enter` or `d`: toggle expanded detail
- `v`: cycle `Quiet` → `Summary` → `Detailed` → `Debug`
- `n`: compose a contextual prompt (`ReadOnly`) or fresh governed intent (`GovernedChange`)
- `a` / `x` / `r`: confirm approve, deny, or reply to a pending decision / run (requires `GovernedChange` mode)
- `c` / `u`: confirm cancel or resume an interrupted run (requires `GovernedChange` mode)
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
