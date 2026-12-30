mod common;
use common::write_executable;

use amnion::app::{App, DetailTab, InputMode};
use amnion::decapod_enrichment::{
    DecapodCapabilitySet, DecapodEnrichmentAdapter, DecapodEnrichmentConfig,
    INQUIRY_ANSWER_SCHEMA_V1, InquiryScope, InquisitionRpcInputs, ObservationInquiryRequest,
    RpcOpOutcome, answer_observation_inquiry, query_decapod_capabilities,
    synthesize_inquisition_from_rpc_outputs,
};
use amnion::events::{
    RevisionAnchor, SelectionEntityKind, SourceEvent, SourceFreshness, SourceType,
    sanitize_observed_value, strip_private_prompt_and_reasoning,
};
use amnion::fixtures;
use amnion::projection::{
    AuthoritativeProofState, CausalLinkStatus, DeliveryLinkState, INQUISITION_PROJECTION_SCHEMA_V1,
    InquisitionCapabilityState, Reducer, ResourceAccountingBasis,
};
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tempfile::tempdir;

fn render_screen(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|frame| ui::draw(frame, app)).expect("draw");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn locate_live_decapod() -> Option<PathBuf> {
    if let Some(env_bin) = std::env::var_os("DECAPOD_BIN") {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Some(p);
        }
    }
    let homebrew = PathBuf::from("/opt/homebrew/bin/decapod");
    if homebrew.is_file() {
        return Some(homebrew);
    }
    Command::new("which")
        .arg("decapod")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        .filter(|p| p.is_file())
}

#[test]
fn live_decapod_enrichment_reconciles_observe_rpcs_without_false_unknown_op_errors() {
    let Some(decapod_bin) = locate_live_decapod() else {
        // Hermetic fallback when decapod binary is absent in minimal CI container.
        return;
    };
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if !repo_root.join(".git").exists() {
        // Hermetic fallback when running inside a detached non-git source archive.
        return;
    }
    let caps = query_decapod_capabilities(&decapod_bin, &repo_root)
        .expect("live decapod must expose capabilities --format json");
    assert!(caps.negotiated);
    assert!(caps.supports("inquisition.impact"));
    assert!(caps.supports("inquisition.coverage"));
    assert!(caps.supports("inquisition.root_cause"));
    assert!(caps.supports("inquisition.delivery_chain"));
    assert!(caps.supports("inquisition.handoff"));
    assert!(caps.supports("observe.causal_graph"));
    assert!(caps.supports("observe.discover"));
    assert!(caps.supports("observe.supply_chain"));
    assert!(caps.supports("observe.resource_accounting"));

    let adapter = DecapodEnrichmentAdapter::new(
        DecapodEnrichmentConfig::for_repo(&repo_root).with_decapod_bin(&decapod_bin),
    );
    let inq = adapter.enrich_inquisition(None);

    assert_eq!(inq.schema_version, INQUISITION_PROJECTION_SCHEMA_V1);
    assert!(
        !inq.grants_current_readiness,
        "live read-only inquisition must preserve grants_current_readiness=false"
    );
    assert!(inq.negotiated_decapod_version.is_some());

    // Zero false diagnostics for the four recurring #37 errors on supported Decapod releases.
    for diag in &inq.diagnostics {
        assert!(
            !diag.contains("Unknown operation: observe.sdlc"),
            "unexpected false observe.sdlc diagnostic: {diag}"
        );
        assert!(
            !diag.contains("Unknown operation: observe.verification_envelopes"),
            "unexpected false observe.verification_envelopes diagnostic: {diag}"
        );
        assert!(
            !diag.contains("Unknown operation: observe.compliance"),
            "unexpected false observe.compliance diagnostic: {diag}"
        );
        assert!(
            !diag.contains("invalid type: null, expected struct CommitCorrelationRef"),
            "unexpected null CommitCorrelationRef error: {diag}"
        );
    }

    // Core inquisition & real observe.* surfaces succeed against live Decapod.
    assert_eq!(inq.impact.status, InquisitionCapabilityState::Available);
    assert_eq!(inq.coverage.status, InquisitionCapabilityState::Available);
    assert_eq!(inq.root_cause.status, InquisitionCapabilityState::Available);
    assert_eq!(
        inq.delivery_chain.status,
        InquisitionCapabilityState::Available
    );
    assert_eq!(inq.handoff.status, InquisitionCapabilityState::Available);
    assert_eq!(inq.sdlc.sdlc_status, InquisitionCapabilityState::Available);
    assert_eq!(
        inq.sdlc.supply_chain_status,
        InquisitionCapabilityState::Available
    );
    assert_eq!(
        inq.sdlc.resource_accounting_status,
        InquisitionCapabilityState::Available
    );

    // Unadvertised optional observe.* probes stay explicit (neither false errors nor fabricated Available).
    if !caps.supports("observe.verification_envelopes") {
        assert!(inq.sdlc.verification_envelopes_status.is_not_advertised());
        assert!(!inq.sdlc.verification_envelopes_status.is_available());
    }
    if !caps.supports("observe.compliance") {
        assert!(inq.sdlc.compliance_status.is_not_advertised());
        assert!(!inq.sdlc.compliance_status.is_available());
    }

    // Live nested Decapod delivery_chain, impact, supply_chain, and resource_accounting parse accurately.
    assert_eq!(inq.delivery_chain.links.len(), 8);
    assert!(inq.sdlc.supply_chain_provenance_tier.is_some());
    assert!(!inq.sdlc.resource_burn.grants_current_readiness);
    assert_eq!(
        inq.sdlc.resource_burn.accounting_basis,
        ResourceAccountingBasis::Unknown,
        "empty counters must remain Unknown rather than coerced to Actual or zero"
    );
    assert_eq!(inq.sdlc.resource_burn.total_tokens, None);
    assert_eq!(inq.unavailable_capability_count(), 0);
}

#[test]
fn capability_negotiation_queries_only_advertised_ops_passes_typed_correlation_and_keeps_missing_explicit()
 {
    let dir = tempdir().expect("tempdir");
    let log_file = dir.path().join("invocations.log");
    let commit_sha = "7d40e867512a5781549aebd7bf77d266b398b655";

    let fake_decapod = write_executable(
        dir.path(),
        "fake-decapod-0201",
        &format!(
            r#"#!/bin/sh
set -eu
PATH="/usr/bin:/bin:${{PATH:-}}"
echo "$@" >> "{log}"
if [ "$1" = "capabilities" ]; then
  cat <<'JSON'
{{
  "version": "0.201.2",
  "capabilities": [
    {{"name": "inquisition.coverage"}},
    {{"name": "inquisition.root_cause"}},
    {{"name": "inquisition.delivery_chain"}},
    {{"name": "inquisition.handoff"}},
    {{"name": "observe.causal_graph"}},
    {{"name": "observe.discover"}},
    {{"name": "observe.resource_accounting"}},
    {{"name": "observe.telemetry"}}
  ]
}}
JSON
  exit 0
fi

op="$3"
params=""
if [ "${{#}}" -ge 5 ] && [ "$4" = "--params" ]; then
  params="$5"
fi

case "$op" in
  observe.sdlc|observe.verification_envelopes|observe.compliance|inquisition.impact|observe.supply_chain)
    echo "FORBIDDEN_UNADVERTISED_CALL:$op" >&2
    exit 99
    ;;
  observe.resource_accounting)
    case "$params" in
      *'"commit_sha":"{sha}"'*)
        cat <<'JSON'
{{
  "success": true,
  "result": {{
    "schema_version": "decapod.resource-metering.v1",
    "vendor_neutral": true,
    "grants_readiness": false,
    "report_digest": "sha256:ra-digest-01",
    "correlation": {{"commit_sha": "{sha}", "branch": "agent/reconcile-37"}},
    "counters": [
      {{"metric_name": "input_tokens", "unit": "tokens_input", "status": "measured", "value": 4200}},
      {{"metric_name": "output_tokens", "unit": "tokens_output", "status": "incomplete", "value": 800}},
      {{"metric_name": "ci_flake_waste", "unit": "flake_wasted_seconds", "status": "unobserved", "value": null}}
    ],
    "violations": []
  }}
}}
JSON
        exit 0
        ;;
      *)
        echo "Validation error: Invalid observe.resource_accounting correlation: missing typed CommitCorrelationRef ($params)" >&2
        exit 1
        ;;
    esac
    ;;
  observe.causal_graph)
    cat <<'JSON'
{{
  "success": true,
  "result": {{
    "schema_version": "decapod.causal-graph.v1",
    "grants_current_readiness": false,
    "revision_anchor": {{"commit_sha": "{sha}", "branch": "agent/reconcile-37"}},
    "edges": [
      {{
        "edge_kind": "spawned_child_session",
        "relationship_basis": "cryptographic_binding",
        "to_node_id": "repo:session:sess-child-verified",
        "evidence_ref": "witness:spawn-01"
      }},
      {{
        "edge_kind": "spawned_child_session",
        "relationship_basis": "heuristic",
        "to_node_id": "repo:session:sess-child-speculative",
        "evidence_ref": "guess:01"
      }}
    ]
  }}
}}
JSON
    exit 0
    ;;
  observe.discover)
    cat <<'JSON'
{{
  "success": true,
  "result": {{
    "discovery": {{
      "anchor": {{"commit_sha": "{sha}", "branch": "agent/reconcile-37"}},
      "cbom_algorithms": [
        {{"algorithm": "SHA-1", "deprecated": true, "occurrence_count": 2, "sample_paths": ["src/legacy.rs"]}}
      ],
      "database_migrations": [],
      "ci_workflows": [{{"path": ".github/workflows/ci.yml", "provider": "github_actions"}}]
    }}
  }}
}}
JSON
    exit 0
    ;;
  inquisition.coverage)
    cat <<'JSON'
{{
  "success": true,
  "result": {{
    "grants_current_readiness": true,
    "receipt": {{"query_digest": "sha256:q1", "result_digest": "sha256:r1", "revision_anchor": {{"commit_sha": "{sha}", "branch": "agent/reconcile-37"}}}},
    "result": {{
      "buckets": {{
        "verified_current": [{{"entity_kind": "claim", "entity_id": "claim-1"}}],
        "asserted_unproven": [{{"entity_kind": "commit", "entity_id": "{sha}"}}],
        "stale_or_drifted": [],
        "contradicted_or_counterexampled": [],
        "abstained_or_inaccessible": [],
        "zero_evidence_blind_spots": []
      }},
      "unobserved_strata": ["delivery_runtime_and_feedback"]
    }}
  }}
}}
JSON
    exit 0
    ;;
  inquisition.root_cause)
    cat <<'JSON'
{{
  "success": true,
  "result": {{
    "grants_current_readiness": false,
    "result": {{"cause_unknown_abstained": true, "overall_verdict": "cause_unknown", "ranked_hypotheses": []}}
  }}
}}
JSON
    exit 0
    ;;
  inquisition.delivery_chain)
    cat <<'JSON'
{{
  "success": true,
  "result": {{
    "grants_current_readiness": false,
    "result": {{
      "links": [
        {{"link_index": 1, "link_kind": "intent", "status": "verified", "detail": "intent recorded"}},
        {{"link_index": 2, "link_kind": "decision_approval", "status": "present_unverified", "detail": "plan DRAFT"}}
      ],
      "first_broken_link": {{"link_index": 2, "link_kind": "decision_approval", "status": "present_unverified"}}
    }}
  }}
}}
JSON
    exit 0
    ;;
  inquisition.handoff)
    cat <<'JSON'
{{
  "success": true,
  "result": {{
    "grants_current_readiness": false,
    "result": {{
      "bundle": {{
        "schema_version": "decapod.portable-context-bundle.v2",
        "rejected_alternatives": ["bypass-gate"],
        "risk_and_abstention_signals": ["delivery_chain_broken_at:link_2:decision_approval"]
      }}
    }}
  }}
}}
JSON
    exit 0
    ;;
  observe.telemetry)
    echo '{{"success":true,"result":{{"cancelled_or_partial_runs":0,"missing_measurements":["human_attention_denominator"]}}}}'
    exit 0
    ;;
  *)
    echo '{{"success":false,"error":{{"code":"unknown_op","message":"unexpected"}}}}'
    exit 1
    ;;
esac
"#,
            log = log_file.display(),
            sha = commit_sha
        ),
    );

    let adapter = DecapodEnrichmentAdapter::new(
        DecapodEnrichmentConfig::for_repo(dir.path()).with_decapod_bin(&fake_decapod),
    );
    let inq = adapter.enrich_inquisition(Some(
        RevisionAnchor::new(commit_sha).with_branch("agent/reconcile-37"),
    ));

    // Verify unadvertised operations were NEVER invoked on the binary.
    let invocations = fs::read_to_string(&log_file).expect("read log");
    assert_eq!(
        invocations.lines().next(),
        Some("capabilities --format json")
    );
    for forbidden in [
        "observe.sdlc",
        "observe.verification_envelopes",
        "observe.compliance",
        "inquisition.impact",
        "observe.supply_chain",
    ] {
        assert!(
            !invocations.contains(forbidden),
            "adapter must not invoke unadvertised op {forbidden}; log:\n{invocations}"
        );
    }

    // Required capabilities missing from capabilities JSON stay explicitly CapabilityUnavailable.
    assert!(matches!(
        inq.impact.status,
        InquisitionCapabilityState::CapabilityUnavailable { .. }
    ));
    assert!(matches!(
        inq.sdlc.supply_chain_status,
        InquisitionCapabilityState::CapabilityUnavailable { .. }
    ));
    assert_eq!(inq.unavailable_capability_count(), 2);

    // Optional unadvertised probes stay explicitly NotAdvertised with zero false Unknown op errors.
    assert!(inq.sdlc.verification_envelopes_status.is_not_advertised());
    assert!(inq.sdlc.compliance_status.is_not_advertised());
    assert!(
        !inq.diagnostics
            .iter()
            .any(|d| d.contains("observe.compliance")
                || d.contains("observe.verification_envelopes"))
    );

    // Real observe.causal_graph + observe.discover + typed observe.resource_accounting succeeded!
    assert_eq!(inq.sdlc.sdlc_status, InquisitionCapabilityState::Available);
    assert_eq!(
        inq.sdlc.resource_accounting_status,
        InquisitionCapabilityState::Available
    );
    assert_eq!(
        inq.sdlc.resource_burn.accounting_basis,
        ResourceAccountingBasis::Estimated
    );
    assert!(inq.sdlc.resource_burn.partial);
    assert_eq!(inq.sdlc.resource_burn.input_tokens, Some(4_200));
    assert_eq!(inq.sdlc.resource_burn.output_tokens, Some(800));
    assert_eq!(inq.sdlc.resource_burn.total_tokens, Some(5_000));
    assert_eq!(inq.sdlc.resource_burn.ci_flake_waste_seconds, None);
    assert!(!inq.sdlc.resource_burn.grants_current_readiness);

    // Only cryptographically established causal session edge survived; heuristic edge excluded!
    assert_eq!(inq.causal_session_refs.len(), 1);
    assert_eq!(inq.causal_session_refs[0].session_id, "sess-child-verified");
    assert_eq!(
        inq.causal_session_refs[0].status,
        CausalLinkStatus::Established
    );
    assert!(!inq.causal_session_refs[0].grants_current_readiness);

    // Live nested coverage, delivery_chain, handoff, and root_cause parsed cleanly + clamped.
    assert!(!inq.grants_current_readiness);
    assert_eq!(inq.coverage.verified_current, vec!["claim:claim-1"]);
    assert_eq!(
        inq.coverage.zero_evidence_blind_spots,
        vec!["stratum:delivery_runtime_and_feedback"]
    );
    assert!(inq.root_cause.cause_unknown);
    assert_eq!(
        inq.delivery_chain.first_broken_link.as_deref(),
        Some("decision_approval")
    );
    assert_eq!(inq.delivery_chain.links[1].state, DeliveryLinkState::Broken);
    assert_eq!(
        inq.handoff.bundle_version.as_deref(),
        Some("decapod.portable-context-bundle.v2")
    );
    assert_eq!(inq.sdlc.cbom_blockers.len(), 1);
    assert_eq!(inq.sdlc.cbom_blockers[0].algorithm, "SHA-1");
}

#[test]
fn failed_discovery_never_probes_or_exposes_provider_output() {
    for (reply, diagnostic) in [
        (None, "launch failed"),
        (Some("echo private_marker >&2; exit 7"), "exit status: 7"),
        (Some("echo private_marker"), "invalid response"),
        (Some("exit 0"), "invalid response"),
        (
            Some("echo '{\"capabilities\":[\"inquisition.impact\",null]}'"),
            "invalid response",
        ),
        (
            Some("echo 'unknown_op: private_marker' >&2; exit 1"),
            "exit status: 1",
        ),
    ] {
        let dir = tempdir().unwrap();
        let log = dir.path().join("calls");
        let bin = match reply {
            Some(body) => write_executable(
                dir.path(),
                "private_marker",
                &format!("#!/bin/sh\necho \"$*\" >> calls\n{body}\n"),
            ),
            None => dir.path().join("private_marker"),
        };
        let projection = DecapodEnrichmentAdapter::new(
            DecapodEnrichmentConfig::for_repo(dir.path()).with_decapod_bin(bin),
        )
        .enrich_inquisition(None);
        if reply.is_some() {
            assert_eq!(
                fs::read_to_string(log).unwrap(),
                "capabilities --format json\n"
            );
        }
        assert_eq!(projection.unavailable_capability_count(), 10);
        assert!(matches!(
            projection.impact.status,
            InquisitionCapabilityState::CapabilityUnavailable { ref operation, ref reason }
                if operation == "inquisition.impact" && reason.contains("capabilities") && reason.contains(diagnostic)
        ));
        assert!(matches!(
            projection.overall_freshness,
            amnion::events::SourceFreshness::Unavailable { .. }
        ));
        assert!(!projection.grants_current_readiness);
        assert!(
            !serde_json::to_string(&projection)
                .unwrap()
                .contains("private_marker")
        );
    }
}

#[test]
fn only_explicitly_unsupported_discovery_enables_legacy_probes() {
    for (reply, legacy) in [
        ("echo '{\"capabilities\":[]}'", false),
        (
            "echo \"error: unrecognized subcommand 'capabilities'\" >&2; exit 2",
            true,
        ),
    ] {
        let dir = tempdir().unwrap();
        let bin = write_executable(
            dir.path(),
            "fake-decapod",
            &format!(
                "#!/bin/sh\necho \"$*\" >> calls\nif [ \"$1\" = capabilities ]; then {reply}; else exit 1; fi\n"
            ),
        );
        let projection = DecapodEnrichmentAdapter::new(
            DecapodEnrichmentConfig::for_repo(dir.path()).with_decapod_bin(bin),
        )
        .enrich_inquisition(None);
        let log = fs::read_to_string(dir.path().join("calls")).unwrap();
        let mut calls = log.lines();
        assert_eq!(calls.next(), Some("capabilities --format json"));
        if legacy {
            assert_eq!(calls.next(), Some("rpc --op inquisition.impact"));
            assert!(calls.any(|call| call == "rpc --op observe.telemetry"));
        } else {
            assert_eq!(calls.next(), None);
            assert!(projection.sdlc.compliance_status.is_not_advertised());
        }
        assert!(!projection.impact.status.is_available());
        assert!(!projection.grants_current_readiness);
    }
}

#[test]
fn resource_accounting_without_valid_commit_sha_never_sends_null_correlation() {
    let dir = tempdir().expect("tempdir"); // intentionally NOT a git repo
    let fake_decapod = write_executable(
        dir.path(),
        "fake-decapod-nongit",
        r#"#!/bin/sh
set -eu
PATH="/usr/bin:/bin:${PATH:-}"
if [ "$1" = "capabilities" ]; then
  echo '{"version":"0.201.2","capabilities":[{"name":"observe.resource_accounting"}]}'
  exit 0
fi
if [ "$3" = "observe.resource_accounting" ]; then
  echo "SHOULD_NOT_CALL_WITHOUT_COMMIT_SHA" >&2
  exit 99
fi
exit 1
"#,
    );
    let adapter = DecapodEnrichmentAdapter::new(
        DecapodEnrichmentConfig::for_repo(dir.path()).with_decapod_bin(&fake_decapod),
    );
    let inq = adapter.enrich_inquisition(None);
    assert!(matches!(
        inq.sdlc.resource_accounting_status,
        InquisitionCapabilityState::CapabilityUnavailable { ref operation, ref reason }
        if operation == "observe.resource_accounting" && reason.contains("CommitCorrelationRef")
    ));
    assert_eq!(
        inq.sdlc.resource_burn.accounting_basis,
        ResourceAccountingBasis::Unknown
    );
    assert_eq!(inq.sdlc.resource_burn.total_tokens, None);
    assert!(!inq.grants_current_readiness);
}

#[test]
fn pincher_60_and_darkmatter_130_causal_refs_only_when_established_and_resource_missing_partial_corrected()
 {
    let events = vec![
        SourceEvent::new(
            "e1",
            "intent.created",
            "2026-12-23T20:00:00Z",
            SourceType::Pincher,
            "intent/p60",
        )
        .with_repo_id("DecapodLabs/amnion")
        .with_session("sess-main-60")
        .with_payload(json!({ "title": "Project Pincher #60 telemetry" })),
        // Unestablished/speculative parent & child refs MUST NOT attach!
        SourceEvent::new(
            "e2",
            "session.causal.linked",
            "2026-12-23T20:00:01Z",
            SourceType::Pincher,
            "intent/p60",
        )
        .with_session("sess-main-60")
        .with_parent_session("sess-guessed-parent")
        .with_child_session("sess-guessed-child")
        .with_payload(json!({
            "relationship_basis": "temporal_proximity",
            "inferred": true,
            "causal_links": [
                { "relation": "child_session", "session_id": "sess-speculative", "speculative": true },
                { "relation": "parent_session", "session_id": "sess-main-60", "established": true }
            ]
        })),
        // Established parent + child causal links with evidence_ref MUST attach cleanly.
        SourceEvent::new(
            "e3",
            "session.child.spawned",
            "2026-12-23T20:00:02Z",
            SourceType::Pincher,
            "intent/p60",
        )
        .with_session("sess-main-60")
        .with_parent_session("sess-parent-established")
        .with_child_session("sess-child-1")
        .with_payload(json!({
            "causal_established": true,
            "evidence_ref": "spawn:rcpt-01",
            "causal_links": [
                { "relation": "child_session", "session_id": "sess-child-erroneous", "established": true, "evidence_ref": "spawn:rcpt-02" }
            ]
        })),
        // Corrected causal link revokes erroneous child cleanly.
        SourceEvent::new(
            "e4",
            "session.causal.corrected",
            "2026-12-23T20:00:03Z",
            SourceType::Decapod,
            "intent/p60",
        )
        .with_session("sess-main-60")
        .with_payload(json!({
            "supersedes_session_id": "sess-child-erroneous",
            "child_session_id": "sess-child-2",
            "causal_established": true,
            "evidence_ref": "decapod:witness-03"
        })),
        // 1) Missing/unknown resource accounting: must preserve Unknown + None (never 0).
        SourceEvent::new(
            "e5",
            "resource.observed",
            "2026-12-23T20:00:04Z",
            SourceType::Pincher,
            "intent/p60",
        )
        .with_payload(json!({
            "accounting_basis": "unknown",
            "total_tokens": 0,
            "source_freshness": "unknown",
            "telemetry_source": "pincher/runtime",
            "grants_current_readiness": true
        })),
    ];

    let mut reducer = Reducer::new();
    reducer.apply_batch(events);
    let p_missing = reducer.state().projection("intent/p60").expect("proj");

    // Causal assertions: only established non-self links present; revoked child removed.
    assert_eq!(
        p_missing.custody.parent_session_id.as_deref(),
        Some("sess-parent-established")
    );
    assert_eq!(
        p_missing.custody.child_session_ids,
        vec!["sess-child-1".to_string(), "sess-child-2".to_string()]
    );
    assert!(
        !p_missing
            .custody
            .child_session_ids
            .contains(&"sess-guessed-child".to_string())
    );
    assert!(
        !p_missing
            .custody
            .child_session_ids
            .contains(&"sess-child-erroneous".to_string())
    );
    assert!(
        p_missing
            .custody
            .causal_session_refs
            .iter()
            .all(|r| r.status == CausalLinkStatus::Established && !r.grants_current_readiness)
    );

    // Missing resource accounting preserves Unknown and strips coerced 0.
    let burn_unknown = p_missing.effective_resource_burn().expect("burn unknown");
    assert_eq!(
        burn_unknown.accounting_basis,
        ResourceAccountingBasis::Unknown
    );
    assert_eq!(burn_unknown.total_tokens, None);
    assert_eq!(burn_unknown.source_freshness, SourceFreshness::Unknown);
    assert!(!burn_unknown.grants_current_readiness);
    assert!(!p_missing.pr_ready);
    assert_eq!(p_missing.proof_state, AuthoritativeProofState::Incomplete);

    // 2) Partial estimated resource accounting with stale freshness.
    reducer.apply(
        SourceEvent::new(
            "e6",
            "resource.observed",
            "2026-12-23T20:00:05Z",
            SourceType::Pincher,
            "intent/p60",
        )
        .with_payload(json!({
            "accounting_basis": "estimated",
            "input_tokens": 3100,
            "source_freshness": "stale",
            "age_seconds": 45,
            "accounting_revision": "rev-est-1",
            "telemetry_source": "pincher/runtime"
        })),
    );
    let p_partial = reducer.state().projection("intent/p60").expect("proj");
    let burn_est = p_partial.effective_resource_burn().expect("burn est");
    assert_eq!(
        burn_est.accounting_basis,
        ResourceAccountingBasis::Estimated
    );
    assert!(burn_est.partial);
    assert!(!burn_est.corrected);
    assert_eq!(burn_est.input_tokens, Some(3100));
    assert_eq!(burn_est.output_tokens, None);
    assert_eq!(
        burn_est.source_freshness,
        SourceFreshness::Stale { age_seconds: 45 }
    );

    // 3) Corrected actual resource accounting supersedes estimate cleanly without granting readiness.
    reducer.apply(
        SourceEvent::new(
            "e7",
            "resource.corrected",
            "2026-12-23T20:00:06Z",
            SourceType::Decapod,
            "intent/p60",
        )
        .with_payload(json!({
            "accounting_basis": "actual",
            "input_tokens": 3250,
            "output_tokens": 750,
            "total_tokens": 4000,
            "retry_count": 1,
            "source_freshness": "fresh",
            "supersedes_revision": "rev-est-1",
            "accounting_revision": "rev-actual-2",
            "telemetry_source": "observe.resource_accounting",
            "grants_current_readiness": true
        })),
    );
    let p_corr = reducer.state().projection("intent/p60").expect("proj");
    let burn_actual = p_corr.effective_resource_burn().expect("burn actual");
    assert_eq!(
        burn_actual.accounting_basis,
        ResourceAccountingBasis::Actual
    );
    assert!(burn_actual.corrected);
    assert!(!burn_actual.partial);
    assert_eq!(burn_actual.total_tokens, Some(4000));
    assert_eq!(burn_actual.source_freshness, SourceFreshness::Fresh);
    assert!(!burn_actual.grants_current_readiness);
    assert!(!p_corr.pr_ready);
    assert_eq!(p_corr.proof_state, AuthoritativeProofState::Incomplete);

    // SessionSummary exposes established lineage and actual resource accounting.
    let summary = p_corr.session_summary();
    assert_eq!(
        summary.parent_session_id.as_deref(),
        Some("sess-parent-established")
    );
    assert_eq!(summary.child_session_ids.len(), 2);
    assert_eq!(
        summary.resource_burn.as_ref().map(|b| b.accounting_basis),
        Some(ResourceAccountingBasis::Actual)
    );
    assert!(!summary.pr_ready);
}

#[test]
fn no_leaked_raw_prompts_hidden_reasoning_or_modal_ceremony_in_readonly_projections() {
    let secret_cot = "SECRET_CHAIN_OF_THOUGHT_DO_NOT_LEAK";
    let secret_sys = "PRIVATE_SYSTEM_PROMPT_INSTRUCTIONS_XYZ";
    let secret_raw = "RAW_UNREDACTED_OPERATOR_PROMPT_999";

    let cleaned = strip_private_prompt_and_reasoning(&format!(
        "Visible summary <thinking>{secret_cot}</thinking>\nSystem prompt: {secret_sys}\nTrailing <reasoning>UNCLOSED_FRAGMENT"
    ));
    assert!(cleaned.contains("Visible summary"));
    assert!(!cleaned.contains(secret_cot));
    assert!(!cleaned.contains(secret_sys));
    assert!(!cleaned.contains("UNCLOSED_FRAGMENT"));

    let sanitized_json = sanitize_observed_value(&json!({
        "reasoning_effort": "high",
        "hidden_reasoning": secret_cot,
        "reasoning_content": secret_cot,
        "chain_of_thought": secret_cot,
        "raw_prompt": secret_raw,
        "system_prompt": secret_sys,
        "developer_prompt": secret_sys,
        "visible": format!("Clean reply <thought>{secret_cot}</thought>")
    }));
    assert_eq!(sanitized_json["reasoning_effort"], "high");
    assert!(sanitized_json.get("hidden_reasoning").is_none());
    assert!(sanitized_json.get("raw_prompt").is_none());
    assert!(sanitized_json.get("system_prompt").is_none());
    assert_eq!(sanitized_json["visible"], "Clean reply");

    let mut inq_val = serde_json::to_value(fixtures::demo_inquisition_projection()).expect("val");
    inq_val["grants_current_readiness"] = json!(true);
    inq_val["diagnostics"] = json!([format!("diag <thinking>{secret_cot}</thinking>")]);
    inq_val["hidden_reasoning"] = json!(secret_cot);
    inq_val["raw_prompt"] = json!(secret_raw);

    let events = vec![
        SourceEvent::new(
            "e1",
            "intent.created",
            "2026-12-23T20:10:00Z",
            SourceType::Pincher,
            "intent/redaction-37",
        )
        .with_repo_id("DecapodLabs/amnion")
        .with_payload(json!({
            "title": format!("Inspect telemetry <thinking>{secret_cot}</thinking>"),
            "raw_prompt": secret_raw,
            "system_prompt": secret_sys,
            "reasoning_effort": "high"
        })),
        // Streaming hidden-reasoning channel delta must be dropped completely.
        SourceEvent::new(
            "e2",
            "assistant.delta",
            "2026-12-23T20:10:01Z",
            SourceType::Pincher,
            "intent/redaction-37",
        )
        .with_payload(json!({
            "channel": "thinking",
            "delta": secret_cot
        })),
        SourceEvent::new(
            "e3",
            "assistant.message",
            "2026-12-23T20:10:02Z",
            SourceType::Pincher,
            "intent/redaction-37",
        )
        .with_payload(json!({
            "content": format!("Observed status cleanly. <thinking>{secret_cot}</thinking>"),
            "reasoning_content": secret_cot,
            "system_prompt": secret_sys
        })),
        SourceEvent::new(
            "e4",
            "inquisition.observed",
            "2026-12-23T20:10:03Z",
            SourceType::Decapod,
            "intent/redaction-37",
        )
        .with_payload(json!({ "inquisition": inq_val })),
    ];

    let state = Reducer::new().reduce(events);
    let proj = state.projection("intent/redaction-37").expect("projection");
    assert_eq!(proj.model_binding.reasoning_effort.as_deref(), Some("high"));
    assert!(!proj.pr_ready);
    assert!(!proj.inquisition.as_ref().unwrap().grants_current_readiness);

    let serialized = serde_json::to_string(&proj).expect("serialize projection");
    assert!(!serialized.contains(secret_cot), "hidden reasoning leaked!");
    assert!(!serialized.contains(secret_sys), "system prompt leaked!");
    assert!(!serialized.contains(secret_raw), "raw prompt leaked!");

    // TUI projection requires ZERO modal or manual ceremony and renders cleanly in monochrome.
    let mut app = App::new(state.projections());
    app.set_monochrome(true);
    assert_eq!(app.input_mode, InputMode::Normal);
    app.handle_key(KeyEvent::new(KeyCode::Char('7'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, DetailTab::Inquisition);
    assert_eq!(app.input_mode, InputMode::Normal);

    let screen = render_screen(&app, 140, 120);
    assert!(screen.contains("[METER:ACTUAL]"));
    assert!(screen.contains("[BURN]"));
    assert!(screen.contains("grants_current_readiness=false"));
    assert!(!screen.contains(secret_cot));
    assert!(!screen.contains(secret_sys));
    assert!(!screen.contains(secret_raw));
}

#[test]
fn inquiry_consumes_observations_for_specific_questions_and_qualifies_scope_freshness_and_authz() {
    let inq = fixtures::demo_inquisition_projection();
    let mut auth_repos = BTreeSet::new();
    auth_repos.insert("DecapodLabs/amnion".to_string());

    // 1. Different questions produce distinct, observation-grounded answers (never parroting identical summaries).
    let q_delivery = answer_observation_inquiry(
        &ObservationInquiryRequest {
            question: "Which link broke in the delivery chain?".to_string(),
            scope: InquiryScope::SelectedObject {
                repo_id: "DecapodLabs/amnion".to_string(),
                entity_kind: SelectionEntityKind::CiRun,
                entity_id: "sdlc:ci/run-9042".to_string(),
                label: "projection-contract".to_string(),
                revision: Some("cand-sha-7f3e9a1204bc".to_string()),
                stale: false,
            },
            authorized_repos: auth_repos.clone(),
        },
        Some(&inq),
        &[],
    );
    let q_resources = answer_observation_inquiry(
        &ObservationInquiryRequest {
            question: "What is the current token resource burn?".to_string(),
            scope: InquiryScope::Repository {
                repo_id: "DecapodLabs/amnion".to_string(),
                revision: Some("cand-sha-7f3e9a1204bc".to_string()),
            },
            authorized_repos: auth_repos.clone(),
        },
        Some(&inq),
        &[],
    );
    let q_unrelated = answer_observation_inquiry(
        &ObservationInquiryRequest {
            question: "What was the marketing webinar attendance yesterday?".to_string(),
            scope: InquiryScope::Repository {
                repo_id: "DecapodLabs/amnion".to_string(),
                revision: Some("cand-sha-7f3e9a1204bc".to_string()),
            },
            authorized_repos: auth_repos.clone(),
        },
        Some(&inq),
        &[],
    );

    assert_eq!(q_delivery.schema_version, INQUIRY_ANSWER_SCHEMA_V1);
    assert!(q_delivery.authorized);
    assert!(!q_delivery.abstained);
    assert!(q_delivery.answer.contains("validation_proof"));
    assert!(q_delivery.scope_qualification.contains("sdlc:ci/run-9042"));
    assert!(!q_delivery.grants_current_readiness);
    assert!(!q_delivery.requires_modal_ceremony);

    assert!(q_resources.authorized);
    assert!(!q_resources.abstained);
    assert!(q_resources.answer.contains("162300"));
    assert!(q_resources.answer.contains("actual"));
    assert_ne!(q_delivery.answer, q_resources.answer);

    // Unrelated question MUST abstain explicitly rather than parroting generic counts or inventing facts.
    assert!(q_unrelated.abstained);
    assert!(
        q_unrelated
            .evidence_qualifications
            .iter()
            .any(|q| q.contains("question_outside_observed_evidence"))
    );
    assert!(!q_unrelated.answer.contains("162300"));
    assert!(!q_unrelated.answer.contains("validation_proof"));

    // 2. Stale/mismatched selected object & missing evidence are explicitly qualified.
    let mut stale_inq = fixtures::degraded_inquisition_projection();
    stale_inq.overall_freshness = SourceFreshness::Stale { age_seconds: 600 };
    let q_stale = answer_observation_inquiry(
        &ObservationInquiryRequest {
            question: "What is the blast radius impact?".to_string(),
            scope: InquiryScope::SelectedObject {
                repo_id: "DecapodLabs/amnion".to_string(),
                entity_kind: SelectionEntityKind::Component,
                entity_id: "src/projection.rs".to_string(),
                label: "projection reducer".to_string(),
                revision: Some("other-rev-9999".to_string()),
                stale: true,
            },
            authorized_repos: auth_repos.clone(),
        },
        Some(&stale_inq),
        &[],
    );
    assert!(q_stale.abstained);
    assert!(
        q_stale
            .evidence_qualifications
            .iter()
            .any(|q| q.contains("selected_object_stale"))
    );
    assert!(
        q_stale
            .evidence_qualifications
            .iter()
            .any(|q| q.contains("revision_mismatch"))
    );
    assert!(
        q_stale
            .evidence_qualifications
            .iter()
            .any(|q| q.contains("stale_evidence"))
    );
    assert!(!q_stale.unavailable_capabilities.is_empty());

    // 3. Explicit estate scope qualifies All Workspaces without inventing a single repository.
    let q_estate = answer_observation_inquiry(
        &ObservationInquiryRequest {
            question: "What is the estate workspace status?".to_string(),
            scope: InquiryScope::Estate {
                repo_ids: vec![],
                unselected: true,
            },
            authorized_repos: auth_repos.clone(),
        },
        None,
        &[],
    );
    assert!(q_estate.authorized);
    assert!(q_estate.abstained);
    assert!(q_estate.scope_qualification.contains("All Workspaces"));
    assert!(
        q_estate
            .evidence_qualifications
            .iter()
            .any(|q| q.contains("estate_scope"))
    );
    assert!(
        q_estate
            .evidence_qualifications
            .iter()
            .any(|q| q.contains("missing_evidence"))
    );

    // 4. No authorized repository fails closed without leaking observations.
    let q_unauth = answer_observation_inquiry(
        &ObservationInquiryRequest {
            question: "What is the delivery chain status?".to_string(),
            scope: InquiryScope::Repository {
                repo_id: "DecapodLabs/unauthorized-repo".to_string(),
                revision: None,
            },
            authorized_repos: auth_repos,
        },
        Some(&inq),
        &[],
    );
    assert!(!q_unauth.authorized);
    assert!(q_unauth.abstained);
    assert!(!q_unauth.answer.contains("validation_proof"));
    assert!(
        q_unauth
            .evidence_qualifications
            .iter()
            .any(|q| q.contains("no_authorized_repository"))
    );
    assert!(!q_unauth.grants_current_readiness);

    // 5. Synthesizing inputs with Capabilities set omits false diagnostics when optional ops are NotAdvertised.
    let caps = DecapodCapabilitySet {
        version: Some("0.201.2".to_string()),
        operations: BTreeSet::from(["observe.causal_graph".to_string()]),
        negotiated: true,
    };
    let inputs = InquisitionRpcInputs {
        sdlc: RpcOpOutcome::not_advertised("observe.sdlc", "replaced by observe.causal_graph"),
        causal_graph: RpcOpOutcome::Available(json!({"success": true, "result": {"edges": []}})),
        verification_envelopes: RpcOpOutcome::not_advertised(
            "observe.verification_envelopes",
            "optional",
        ),
        compliance: RpcOpOutcome::not_advertised("observe.compliance", "optional"),
        capabilities: Some(caps),
        ..InquisitionRpcInputs::default()
    };
    let synth = synthesize_inquisition_from_rpc_outputs(&inputs, "2026-12-23T20:30:00Z");
    assert_eq!(
        synth.sdlc.sdlc_status,
        InquisitionCapabilityState::Available
    );
    assert!(synth.sdlc.verification_envelopes_status.is_not_advertised());
    assert!(synth.sdlc.compliance_status.is_not_advertised());
    assert!(!synth.grants_current_readiness);
}
