use amnion::app::{App, DetailTab, Verbosity};
use amnion::events::{
    EvidenceApplicability, PINCHER_HOST_SCHEMA_V1, QuietActivityClass, SourceEvent,
    SourceFreshness, SourceType,
};
use amnion::projection::{Attention, AuthoritativeProofState, Reducer};
use amnion::ui;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::{Value, json};

fn make_event(
    intent_id: &str,
    event_id: &str,
    sequence: u64,
    event_type: &str,
    source_type: SourceType,
    timestamp: &str,
    payload: Value,
) -> SourceEvent {
    let raw = json!({
        "schema_version": PINCHER_HOST_SCHEMA_V1,
        "event_id": event_id,
        "sequence": sequence,
        "event_type": event_type,
        "source_timestamp": timestamp,
        "source_type": match source_type {
            SourceType::Decapod => "decapod",
            SourceType::Pincher => "pincher",
            _ => "pincher",
        },
        "freshness": "fresh",
        "intent_id": intent_id,
        "run_id": format!("run-{intent_id}"),
        "repo_id": "repo:amnion-19",
        "decapod_session_id": "sess-19",
        "accepted_rev": "1111111111111111111111111111111111111111",
        "candidate_sha": "2222222222222222222222222222222222222222",
        "payload": payload,
    });
    SourceEvent::from_json(&raw.to_string()).expect("valid event")
}

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn deterministic_evidence_completion_fixtures_cover_all_seven_scenarios_and_out_of_order_reload_19()
{
    let receipt_sha = "a".repeat(64);
    let cand = "2222222222222222222222222222222222222222";
    let base = "1111111111111111111111111111111111111111";

    // 1. Supported completion (with progress observations, visual ref that does NOT prove correctness,
    //    and canonical Decapod validation + proof receipts).
    let supported_events = vec![
        make_event(
            "int-supported",
            "s-1",
            1,
            "intent.created",
            SourceType::Pincher,
            "2026-12-14T08:00:00Z",
            json!({ "title": "Ship evidence-first completion" }),
        ),
        make_event(
            "int-supported",
            "s-2",
            2,
            "tool.finished",
            SourceType::Pincher,
            "2026-12-14T08:00:02Z",
            json!({ "tool": "write_file", "touched_files": ["src/ui.rs"], "ok": true }),
        ),
        make_event(
            "int-supported",
            "s-3",
            3,
            "progress.observed",
            SourceType::Pincher,
            "2026-12-14T08:00:03Z",
            json!({
                "kind": "implementation",
                "delta": "criterion_closed",
                "attempt": 1,
                "summary": "Added concise evidence summary to Summary tab",
                "candidate_sha": cand,
                "evidence_refs": ["commit:2222222"],
                "grants_readiness": true
            }),
        ),
        make_event(
            "int-supported",
            "s-4",
            4,
            "assessment.observed",
            SourceType::Pincher,
            "2026-12-14T08:00:04Z",
            json!({
                "assessment_id": "vis-1",
                "subject_sha": cand,
                "criterion": "Monochrome 80-col layout check",
                "kind": "visual_observation",
                "result": "passed",
                "applicability": "current",
                "evidence_refs": ["artifact:tui-capture-80col.txt"],
                "limitations": ["Visual snapshot does not prove functional correctness"]
            }),
        ),
        make_event(
            "int-supported",
            "s-5",
            5,
            "validation.passed",
            SourceType::Decapod,
            "2026-12-14T08:00:05Z",
            json!({ "validation_id": "val-19-ok", "commit_sha": cand }),
        ),
        make_event(
            "int-supported",
            "s-6",
            6,
            "proof.verified",
            SourceType::Decapod,
            "2026-12-14T08:00:06Z",
            json!({ "proof_id": "prf-19-ok", "commit_sha": cand }),
        ),
        make_event(
            "int-supported",
            "s-7",
            7,
            "validation.receipt",
            SourceType::Decapod,
            "2026-12-14T08:00:07Z",
            json!({
                "receipt_id": "rcpt-19-ok",
                "receipt_sha256": receipt_sha,
                "candidate_sha": cand,
                "head_sha": cand,
                "accepted_rev": base,
                "repo_id": "repo:amnion-19",
                "session_id": "sess-19",
                "intent_id": "int-supported",
                "verified": true,
                "publication_ready": true
            }),
        ),
    ];

    // Out-of-order replay: feed events reversed and assert exact refs survive identically!
    let forward_proj = Reducer::new()
        .reduce(supported_events.clone())
        .projections()
        .pop()
        .unwrap();
    let mut reversed = supported_events.clone();
    reversed.reverse();
    let reversed_proj = Reducer::new().reduce(reversed).projections().pop().unwrap();

    let summary = forward_proj.evidence_completion_summary();
    assert_eq!(
        summary.activity_class,
        QuietActivityClass::VerifiedCompletion
    );
    assert_eq!(summary.proof_applicability, EvidenceApplicability::Current);
    assert!(summary.next_action.is_none());
    assert!(
        summary
            .applicable_proof_refs
            .iter()
            .any(|r| r.contains("rcpt-19-ok"))
    );
    assert!(
        summary
            .applicable_proof_refs
            .iter()
            .any(|r| r == "commit:2222222")
    );
    assert_eq!(summary.visual_functional_refs.len(), 1);
    assert!(
        !summary.visual_functional_refs[0].proves_correctness,
        "visual observation must never claim to prove correctness"
    );
    // Observational progress record never self-grants readiness even if payload claims true.
    assert!(!forward_proj.progress_observations[0].grants_readiness);
    // Exact evidence refs survive out-of-order replay!
    let rev_summary = reversed_proj.evidence_completion_summary();
    assert!(
        rev_summary
            .applicable_proof_refs
            .iter()
            .any(|r| r == "commit:2222222")
    );
    assert!(
        rev_summary
            .applicable_proof_refs
            .iter()
            .any(|r| r.contains("rcpt-19-ok"))
    );

    // 2. Incomplete coverage (progress & failed check observed, no Decapod proof yet -> Missing).
    let incomplete_proj = Reducer::new()
        .reduce(vec![
            make_event(
                "int-incomplete",
                "i-1",
                1,
                "intent.created",
                SourceType::Pincher,
                "2026-12-14T08:01:00Z",
                json!({ "title": "Incomplete check coverage" }),
            ),
            make_event(
                "int-incomplete",
                "i-2",
                2,
                "assessment.observed",
                SourceType::Pincher,
                "2026-12-14T08:01:02Z",
                json!({
                    "assessment_id": "chk-partial",
                    "criterion": "Integration suite",
                    "kind": "independent_check",
                    "result": "retested",
                    "applicability": "unsupported",
                    "evidence_refs": ["check:unit-only"],
                    "limitations": ["Remote integration runner unsupported in offline mode"]
                }),
            ),
        ])
        .projections()
        .pop()
        .unwrap();
    let inc_sum = incomplete_proj.evidence_completion_summary();
    assert_eq!(inc_sum.proof_applicability, EvidenceApplicability::Missing);
    assert!(
        inc_sum
            .exclusions_and_limitations
            .iter()
            .any(|l| l.contains("unsupported"))
    );
    assert!(
        inc_sum
            .failed_rejected_retested
            .iter()
            .any(|f| f.contains("retested"))
    );

    // 3. Stale evidence (historic proof after candidate HEAD advanced).
    let stale_proj = Reducer::new()
        .reduce(vec![
            make_event(
                "int-stale",
                "st-1",
                1,
                "intent.created",
                SourceType::Pincher,
                "2026-12-14T08:02:00Z",
                json!({ "title": "Stale proof after head advance" }),
            ),
            make_event(
                "int-stale",
                "st-2",
                2,
                "proof.historical",
                SourceType::Decapod,
                "2026-12-14T08:02:05Z",
                json!({ "proof_id": "prf-old-1", "commit_sha": "0000000000000000000000000000000000000000" }),
            ),
        ])
        .projections()
        .pop()
        .unwrap();
    let stale_sum = stale_proj.evidence_completion_summary();
    assert_eq!(
        stale_sum.proof_applicability,
        EvidenceApplicability::Historic
    );
    assert!(
        stale_sum
            .exclusions_and_limitations
            .iter()
            .any(|l| l.contains("stale") || l.contains("historic"))
    );
    assert!(!stale_proj.pr_ready);

    // 4. Conflicting claims (non-Decapod ready claim while Decapod validation failed).
    let conflict_proj = Reducer::new()
        .reduce(vec![
            make_event(
                "int-conflict",
                "cf-1",
                1,
                "intent.created",
                SourceType::Pincher,
                "2026-12-14T08:03:00Z",
                json!({ "title": "Conflicting readiness claims" }),
            ),
            make_event(
                "int-conflict",
                "cf-2",
                2,
                "validation.failed",
                SourceType::Decapod,
                "2026-12-14T08:03:02Z",
                json!({ "validation_id": "val-fail-1", "reason": "cargo test failed" }),
            ),
            make_event(
                "int-conflict",
                "cf-3",
                3,
                "run.ready",
                SourceType::Pincher,
                "2026-12-14T08:03:03Z",
                json!({ "summary": "Optimistic claim" }),
            ),
        ])
        .projections()
        .pop()
        .unwrap();
    let cf_sum = conflict_proj.evidence_completion_summary();
    assert!(!conflict_proj.pr_ready);
    assert_eq!(conflict_proj.proof_state, AuthoritativeProofState::Blocked);
    assert!(
        cf_sum
            .failed_rejected_retested
            .iter()
            .any(|f| f.contains("val-fail-1"))
    );

    // 5. Interrupted resumed run (with context renewal and skipped completed effects).
    let resumed_proj = Reducer::new()
        .reduce(vec![
            make_event(
                "int-resumed",
                "rs-1",
                1,
                "intent.created",
                SourceType::Pincher,
                "2026-12-14T08:04:00Z",
                json!({ "title": "Interrupted then renewed run" }),
            ),
            make_event(
                "int-resumed",
                "rs-2",
                2,
                "run.interrupted",
                SourceType::Pincher,
                "2026-12-14T08:04:02Z",
                json!({ "reason": "provider_timeout" }),
            ),
            make_event(
                "int-resumed",
                "rs-3",
                3,
                "context.renewed",
                SourceType::Decapod,
                "2026-12-14T08:04:05Z",
                json!({
                    "renewal_id": "ren-001",
                    "reason": "provider_exhaustion",
                    "custody_task_id": "code_19",
                    "accepted_base_sha": base,
                    "worktree_head_sha": cand,
                    "path_scope": ["src/ui.rs"],
                    "outstanding_criteria": ["cargo-test"],
                    "verified_evidence_refs": ["custody:code_19:gen2"],
                    "skipped_completed_effects": 2,
                    "stale_context_rejected": false
                }),
            ),
        ])
        .projections()
        .pop()
        .unwrap();
    let rs_sum = resumed_proj.evidence_completion_summary();
    assert_eq!(
        rs_sum.activity_class,
        QuietActivityClass::InterruptedResumed
    );
    assert!(
        rs_sum
            .observed_facts
            .iter()
            .any(|f| f.contains("ren-001") && f.contains("skipped_effects=2"))
    );
    assert!(
        rs_sum
            .applicable_proof_refs
            .iter()
            .any(|r| r == "custody:code_19:gen2")
    );

    // 6. Real external blocker (outside Decapod — NOT a routine approval inbox!).
    let blocker_proj = Reducer::new()
        .reduce(vec![
            make_event(
                "int-blocker",
                "bk-1",
                1,
                "intent.created",
                SourceType::Pincher,
                "2026-12-14T08:05:00Z",
                json!({ "title": "External repository permission blocker" }),
            ),
            make_event(
                "int-blocker",
                "bk-2",
                2,
                "external.blocker",
                SourceType::Decapod,
                "2026-12-14T08:05:03Z",
                json!({
                    "kind": "repo_access_denied",
                    "prerequisite": "GitHub push grant",
                    "reason": "Repository write access required by external host"
                }),
            ),
        ])
        .projections()
        .pop()
        .unwrap();
    let bk_sum = blocker_proj.evidence_completion_summary();
    assert_eq!(
        bk_sum.activity_class,
        QuietActivityClass::ExternalPrerequisite
    );
    assert!(
        bk_sum
            .next_action
            .as_deref()
            .unwrap()
            .contains("GitHub push grant")
    );
    assert_eq!(blocker_proj.attention, Attention::ExternalBlocker);

    // 7. Empty history (unknown applicability, honest EmptyHistory class).
    let empty_proj = Reducer::new().reduce(vec![]).projections();
    assert!(empty_proj.is_empty());
    // Single projection with zero observed progress/events via direct deserialization.
    let mut bare = forward_proj.clone();
    bare.events.clear();
    bare.progress_observations.clear();
    bare.context_renewals.clear();
    bare.assessments.clear();
    bare.validation_receipt = None;
    bare.proof_state = AuthoritativeProofState::Incomplete;
    bare.authority = amnion::projection::AuthorityState::NotProvided;
    bare.freshness = SourceFreshness::Unknown;
    let empty_sum = bare.evidence_completion_summary();
    assert_eq!(empty_sum.activity_class, QuietActivityClass::EmptyHistory);
    assert_eq!(
        empty_sum.proof_applicability,
        EvidenceApplicability::Unknown
    );
}

#[test]
fn quiet_summary_detailed_modes_and_monochrome_accessibility_19() {
    let cand = "3333333333333333333333333333333333333333";
    let events = vec![
        make_event(
            "int-modes",
            "m-1",
            1,
            "intent.created",
            SourceType::Pincher,
            "2026-12-14T08:10:00Z",
            json!({ "title": "Progressive drilldown modes" }),
        ),
        make_event(
            "int-modes",
            "m-2",
            2,
            "tool.finished",
            SourceType::Pincher,
            "2026-12-14T08:10:01Z",
            json!({ "tool": "write_file", "touched_files": ["src/projection.rs"], "ok": true }),
        ),
        make_event(
            "int-modes",
            "m-3",
            3,
            "progress.observed",
            SourceType::Pincher,
            "2026-12-14T08:10:02Z",
            json!({
                "kind": "corrective_iteration",
                "delta": "new_verified_fact",
                "attempt": 2,
                "summary": "Fixed clippy warning and re-ran tests",
                "candidate_sha": cand,
                "evidence_refs": ["check:clippy-clean"]
            }),
        ),
        make_event(
            "int-modes",
            "m-4",
            4,
            "assessment.observed",
            SourceType::Decapod,
            "2026-12-14T08:10:03Z",
            json!({
                "assessment_id": "chk-retest-1",
                "subject_sha": cand,
                "criterion": "cargo-test",
                "kind": "independent_check",
                "result": "retested",
                "applicability": "current",
                "evidence_refs": ["receipt:test-retest-1"]
            }),
        ),
        make_event(
            "int-modes",
            "m-5",
            5,
            "assessment.observed",
            SourceType::Pincher,
            "2026-12-14T08:10:04Z",
            json!({
                "assessment_id": "vis-capture-1",
                "subject_sha": cand,
                "criterion": "Calm TUI screenshot",
                "kind": "visual_observation",
                "result": "passed",
                "applicability": "current",
                "evidence_refs": ["artifact:calm-tui.png"]
            }),
        ),
    ];

    let projections = Reducer::new().reduce(events).projections();
    let mut app = App::new(projections);
    app.monochrome = true;
    app.active_tab = DetailTab::Summary;

    let backend = TestBackend::new(140, 48);
    let mut terminal = Terminal::new(backend).unwrap();

    // 1. Quiet mode: concise monochrome badges without detailed ref dump.
    app.verbosity = Verbosity::Quiet;
    app.detail_open = false;
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let quiet_txt = buffer_text(&terminal);
    assert!(quiet_txt.contains("[ACT:RETRY]"), "quiet:\n{quiet_txt}");
    assert!(quiet_txt.contains("[APPL:MISS]"), "quiet:\n{quiet_txt}");
    assert!(
        !quiet_txt.contains("Failed / Rejected / Retested Findings:"),
        "quiet mode must stay concise"
    );

    // 2. Summary mode: adds Material Changes, Observed Progress, and non-authoritative visual disclaimer.
    app.verbosity = Verbosity::Summary;
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let summary_txt = buffer_text(&terminal);
    assert!(
        summary_txt.contains("Material Changes:"),
        "summary:\n{summary_txt}"
    );
    assert!(
        summary_txt.contains("[PROG:FIX]"),
        "summary:\n{summary_txt}"
    );
    assert!(
        summary_txt.contains("non-authoritative; does not prove correctness"),
        "summary:\n{summary_txt}"
    );

    // 3. Detailed mode: exposes exact evidence refs & failed/rejected/retested findings.
    app.verbosity = Verbosity::Detailed;
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let detailed_txt = buffer_text(&terminal);
    assert!(
        detailed_txt.contains("Evidence Refs ("),
        "detailed:\n{detailed_txt}"
    );
    assert!(
        detailed_txt.contains("check:clippy-clean"),
        "detailed:\n{detailed_txt}"
    );
    assert!(
        detailed_txt.contains("Failed / Rejected / Retested Findings:"),
        "detailed:\n{detailed_txt}"
    );
    assert!(
        detailed_txt.contains("chk-retest-1"),
        "detailed:\n{detailed_txt}"
    );
}
