# The Right to Leave: Cross-Session Handoff Guide

Amnion implements [The right to leave](https://decapodlabs.ai/#right-to-leave): you can replace your AI provider mid-task — or leave Decapod Labs itself — without losing your engineering knowledge, governance state, or audit history. Everything authoritative stays in Git and Decapod; an agent session is replaceable. Decapod is strictly an agent-operated governance kernel under the hood — humans supervise, inspect handoffs, and record decisions through `amnion` without ever typing `decapod` CLI commands.

This guide documents the two-agent handoff behavior implemented in Amnion (`v0.5.5`) using `HandoffEnvelopeV2` (`amnion.handoff-summary.v2`) and `amnion decisions resume`.

## What the Next Agent Recovers After the First Session Ends

When the first agent session stops, fails, or is replaced, Amnion builds a bounded, zero-transcript handoff summary (`HandoffEnvelopeV2::generate_from_projection`, max 256 KiB, `contains_raw_transcript: false`) anchored to exact Git coordinates `(repo_id, commit_sha, hash_alg, branch)`:

| Recovered item | Handoff / CLI field | Notes |
| --- | --- | --- |
| Task & originating intent | `task_id`, `intent_anchor` | Anchored to the Decapod task and originating intent rather than raw chat transcripts |
| Selected revision | `repo_id`, `commit_sha`, `hash_alg`, `branch`, `lease_generation` | Must match live Git `HEAD` and the target decision subject; otherwise rejected |
| Permitted decision & evidence refs | `verified_evidence_refs`, decision readback | Only fresh, authoritative Decapod validation receipts matching `HEAD` and candidate enter `verified_evidence_refs` |
| Open claims & assumptions | `open_assumptions`, `rejected_hypotheses`, `active_counterexamples` | Preserves exclusions, limitations, stale assumptions, and dead ends already ruled out |
| Pending/failed check & missing evidence | `unresolved_obligations`, `--open-check` | Retained verbatim on both admission and rejection (`open_checks_retained: true`) |
| Next check | Retained open checks + live Decapod readback | Tells the incoming agent what verification still needs to run before completion |

If the projection does not match the requested `(repo_id, commit_sha, branch)`, `HandoffEnvelopeV2` records a coverage gap in `unresolved_obligations` without copying intent, principal, or evidence from the mismatched projection.

## Two-Agent Handoff Walkthrough

### 1. Read-Only Continuation Check (Second Agent)

A fresh second agent inspects the reconstructed handoff summary and verifies live Git/Decapod state without locking or mutating the decision store:

```bash
amnion --repo . --decisions-file decisions.json decisions resume \
  --decision-id dec-1 \
  --handoff-file handoff.json \
  --check-only \
  --open-check "cargo test" \
  --json
```

In `--check-only` mode:
- Amnion reads `decisions.json` read-only (`DurableDecisionStore::load_from_path`) and validates `handoff.json` (`HandoffEnvelopeV2::parse_and_validate`).
- It runs strict readback against live Git `HEAD` and Decapod task state (`readback_decapod_task_binding_strict` and `list_decapod_todos_live`).
- It outputs a `LiveDecisionActionReport` (`amnion.decision_action.v1`) reporting the exact open checks, missing evidence, provenance checks, and separate `native_resume_status`.

### 2. Stale Replay & Provenance Mismatch (Fail-Closed Rejection)

If a handoff summary is replayed against a different task, moved `HEAD` revision, wrong repository, mismatched lease generation, or mismatched recipient, Amnion rejects it fail-closed (non-zero exit with typed `LiveDecisionFailureKind` diagnostics such as `HandoffProvenanceMismatch`, `InvalidHandoffSummary`, or `HeadCommitDrift`):

```bash
# Example: replaying a handoff bound to an older commit or wrong generation exits non-zero
amnion --repo . --decisions-file decisions.json decisions resume \
  --decision-id dec-1 \
  --handoff-file stale-handoff.json \
  --expected-generation 2 \
  --check-only \
  --json
```

Unresolved checks remain visible in the rejection report so the next agent does not lose track of failed or missing evidence.

### 3. Authorizing Live Continuation (Fresh Custody Required)

When a human or authorized operator records a decision response and the incoming agent holds fresh Decapod custody for the task, live continuation is admitted only through an OS-locked update (`DurableDecisionStore::update_locked`) backed by live Git and Decapod readback:

```bash
amnion --repo . --decisions-file decisions.json decisions respond \
  --decision-id dec-1 \
  --kind approve \
  --rationale "Continue verification on current HEAD" \
  --handoff-file handoff.json \
  --open-check "cargo test" \
  --admit-resume \
  --json
```

## Reconstructed Context vs. Native Resume

Amnion strictly separates **reconstructed context** from **native resume** in both JSON reports and terminal output:

| Surface | What it represents | What it NEVER claims |
| --- | --- | --- |
| **Reconstructed context** (`context_source: "reconstructed_handoff_summary"`, `amnion.handoff-summary.v2`) | Bounded, zero-transcript summary of intent, revision, open assumptions, rejected hypotheses, and unresolved checks reconstructed after a session ends | Never asserts lease yield (`lease_yielded: false`), native session continuity, live custody, or verified proof from a receipt alone (`grants_readiness: false`) |
| **Native resume** (`native_resume_status`: `admissible_with_live_custody`, `possible_after_fresh_decision`, `requires_fresh_reanchor`, `not_possible`) | Whether live Decapod custody, current `HEAD`, and an active decision allow native continuation | Never inferred from a handoff file alone; always recomputed from live Git and Decapod readback |

## Explicit Authority Boundary

Reading a handoff summary grants **no permission to act and no write authority**:

- `reconstructed_context_grants_authority` is always `false`.
- `reconstructed_context_transfers_lease` is always `false`.
- `grants_readiness` is always `false`.
- `narrowed_delegation_paths` is never populated by a reconstructed summary to grant file edit rights.
- Mismatched task, revision, lease generation, or recipient fails closed.
- Before modifying any repository file or running a governed mutation, the second agent must autonomously acquire its own Decapod session, claim the task lease, and satisfy live Decapod authorization gates (humans never run `decapod` CLI commands manually; they interact through `amnion`).
