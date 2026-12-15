use amnion::app::{App, DetailTab, Verbosity};
use amnion::decapod_enrichment::synthesize_from_supervisory_output;
use amnion::events::{
    AssessmentConflictKind, ComparisonContext, ComparisonRole, ComparisonSubjectRef,
    EvidenceApplicability, ObservationPublicationDisposition, PINCHER_HOST_SCHEMA_V1,
    QuietActivityClass, SelectionEntityKind, SourceEvent, SourceFreshness, SourceType,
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

#[test]
fn assessment_replay_preserves_subject_identity_and_never_contaminates_refs_19() {
    let sha_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sha_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let created = make_event(
        "int-ass-subj",
        "as-0",
        1,
        "intent.created",
        SourceType::Pincher,
        "2026-12-14T09:00:00Z",
        json!({ "title": "Assessment identity preservation across subjects" }),
    );
    let ass_a = make_event(
        "int-ass-subj",
        "as-1",
        2,
        "assessment.observed",
        SourceType::Pincher,
        "2026-12-14T09:00:01Z",
        json!({
            "assessment_id": "ass-shared-1",
            "subject_sha": sha_a,
            "criterion": "unit-suite",
            "kind": "independent_check",
            "result": "passed",
            "applicability": "current",
            "evidence_refs": ["receipt:subject-a"],
            "limitations": ["only-a-limitation"],
            "grants_readiness": true
        }),
    );
    let ass_b = make_event(
        "int-ass-subj",
        "as-2",
        3,
        "assessment.observed",
        SourceType::Pincher,
        "2026-12-14T09:00:02Z",
        json!({
            "assessment_id": "ass-shared-1",
            "subject_sha": sha_b,
            "criterion": "unit-suite",
            "kind": "independent_check",
            "result": "failed",
            "applicability": "current",
            "evidence_refs": ["receipt:subject-b"],
            "limitations": ["only-b-limitation"],
            "grants_readiness": true
        }),
    );
    // Exact retry of ass_a with a new event_id (must remain idempotent).
    let ass_a_retry = make_event(
        "int-ass-subj",
        "as-1-retry",
        4,
        "assessment.observed",
        SourceType::Pincher,
        "2026-12-14T09:00:03Z",
        json!({
            "assessment_id": "ass-shared-1",
            "subject_sha": sha_a,
            "criterion": "unit-suite",
            "kind": "independent_check",
            "result": "passed",
            "applicability": "current",
            "evidence_refs": ["receipt:subject-a"],
            "limitations": ["only-a-limitation"],
            "grants_readiness": true
        }),
    );

    // 1. Forward incremental order + retry
    let mut fwd_reducer = Reducer::new();
    for ev in [
        created.clone(),
        ass_a.clone(),
        ass_b.clone(),
        ass_a_retry.clone(),
    ] {
        fwd_reducer.apply(ev);
    }
    let fwd = fwd_reducer
        .reduce(Vec::<SourceEvent>::new())
        .projections()
        .pop()
        .unwrap();

    // 2. Reversed incremental arrival order (B arrives before A!)
    let mut rev_reducer = Reducer::new();
    for ev in [
        created.clone(),
        ass_b.clone(),
        ass_a_retry.clone(),
        ass_a.clone(),
    ] {
        rev_reducer.apply(ev);
    }
    let rev = rev_reducer
        .reduce(Vec::<SourceEvent>::new())
        .projections()
        .pop()
        .unwrap();

    // 3. Cold reload via JSON roundtrip of persisted events
    let raw_lines: Vec<String> = [created, ass_b, ass_a, ass_a_retry]
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();
    let reloaded_events: Vec<SourceEvent> = raw_lines
        .iter()
        .map(|l| SourceEvent::from_json(l).unwrap())
        .collect();
    let reloaded = Reducer::new()
        .reduce(reloaded_events)
        .projections()
        .pop()
        .unwrap();

    for (label, proj) in [
        ("forward", &fwd),
        ("reversed", &rev),
        ("reloaded", &reloaded),
    ] {
        assert_eq!(
            proj.assessments.len(),
            2,
            "{label}: distinct subjects must stay separate records, got {:?}",
            proj.assessments
        );
        let rec_a = proj
            .assessments
            .iter()
            .find(|a| a.subject_sha.as_deref() == Some(sha_a))
            .expect("subject A record missing");
        let rec_b = proj
            .assessments
            .iter()
            .find(|a| a.subject_sha.as_deref() == Some(sha_b))
            .expect("subject B record missing");

        assert_eq!(rec_a.result, "passed", "{label}: subject A verdict");
        assert_eq!(
            rec_a.evidence_refs,
            vec!["receipt:subject-a".to_string()],
            "{label}: B's receipt must NEVER attach to A's outcome"
        );
        assert_eq!(
            rec_a.limitations,
            vec!["only-a-limitation".to_string()],
            "{label}: B's limitation must NEVER attach to A"
        );
        assert!(
            !rec_a.grants_readiness,
            "{label}: grants_readiness must be false"
        );

        assert_eq!(rec_b.result, "failed", "{label}: subject B verdict");
        assert_eq!(
            rec_b.evidence_refs,
            vec!["receipt:subject-b".to_string()],
            "{label}: A's receipt must NEVER attach to B's outcome"
        );
        assert_eq!(
            rec_b.limitations,
            vec!["only-b-limitation".to_string()],
            "{label}: A's limitation must NEVER attach to B"
        );
        assert!(
            !rec_b.grants_readiness,
            "{label}: grants_readiness must be false"
        );

        assert!(
            proj.diagnostics
                .iter()
                .any(|d| d.contains("ass-shared-1") && d.contains("conflict")),
            "{label}: expected conflict diagnostic, got {:?}",
            proj.diagnostics
        );
        assert!(rec_a.identity_conflict && rec_b.identity_conflict);
        assert!(
            proj.assessment_conflicts.iter().any(|c| {
                c.assessment_id == "ass-shared-1"
                    && c.kind == AssessmentConflictKind::SubjectMismatch
            }),
            "{label}: expected typed SubjectMismatch conflict, got {:?}",
            proj.assessment_conflicts
        );
        let summary = proj.evidence_completion_summary();
        assert!(
            summary
                .assessment_conflicts
                .iter()
                .any(|c| c.contains("ass-shared-1") && c.contains("subject_mismatch")),
            "{label}: summary must expose typed conflict: {:?}",
            summary.assessment_conflicts
        );
    }

    assert_eq!(fwd.assessments, rev.assessments);
    assert_eq!(fwd.assessments, reloaded.assessments);
    assert_eq!(fwd.assessment_conflicts, rev.assessment_conflicts);
    assert_eq!(fwd.assessment_conflicts, reloaded.assessment_conflicts);
}

#[test]
fn assessment_changed_criterion_and_contradictory_verdict_on_same_subject_19() {
    let sha_a = "cccccccccccccccccccccccccccccccccccccccc";
    let created = make_event(
        "int-ass-crit",
        "ac-0",
        1,
        "intent.created",
        SourceType::Pincher,
        "2026-12-14T09:10:00Z",
        json!({ "title": "Changed criterion and contradictory verdict replay" }),
    );
    let crit_unit = make_event(
        "int-ass-crit",
        "ac-1",
        2,
        "assessment.observed",
        SourceType::Pincher,
        "2026-12-14T09:10:01Z",
        json!({
            "assessment_id": "ass-crit-1",
            "subject_sha": sha_a,
            "criterion": "unit-tests",
            "kind": "independent_check",
            "result": "passed",
            "applicability": "current",
            "evidence_refs": ["receipt:unit-pass"]
        }),
    );
    let crit_sec = make_event(
        "int-ass-crit",
        "ac-2",
        3,
        "assessment.observed",
        SourceType::Pincher,
        "2026-12-14T09:10:02Z",
        json!({
            "assessment_id": "ass-crit-1",
            "subject_sha": sha_a,
            "criterion": "security-audit",
            "kind": "independent_check",
            "result": "failed",
            "applicability": "current",
            "evidence_refs": ["receipt:sec-fail"]
        }),
    );
    let contra_pass = make_event(
        "int-ass-crit",
        "ac-3",
        4,
        "assessment.observed",
        SourceType::Pincher,
        "2026-12-14T09:10:03Z",
        json!({
            "assessment_id": "ass-contra-1",
            "subject_sha": sha_a,
            "criterion": "lint",
            "kind": "independent_check",
            "result": "passed",
            "applicability": "current",
            "evidence_refs": ["receipt:lint-pass"]
        }),
    );
    let contra_fail = make_event(
        "int-ass-crit",
        "ac-4",
        5,
        "assessment.observed",
        SourceType::Pincher,
        "2026-12-14T09:10:04Z",
        json!({
            "assessment_id": "ass-contra-1",
            "subject_sha": sha_a,
            "criterion": "lint",
            "kind": "independent_check",
            "result": "failed",
            "applicability": "current",
            "evidence_refs": ["receipt:lint-fail"]
        }),
    );

    let proj = Reducer::new()
        .reduce(vec![
            created.clone(),
            crit_unit.clone(),
            crit_sec.clone(),
            contra_pass.clone(),
            contra_fail.clone(),
        ])
        .projections()
        .pop()
        .unwrap();
    // Reversed incremental order must yield identical assessments and conflicts.
    let mut rev_reducer = Reducer::new();
    for ev in [created, contra_fail, contra_pass, crit_sec, crit_unit] {
        rev_reducer.apply(ev);
    }
    let rev_proj = rev_reducer
        .reduce(Vec::<SourceEvent>::new())
        .projections()
        .pop()
        .unwrap();

    assert_eq!(proj.assessments, rev_proj.assessments);
    assert_eq!(proj.assessment_conflicts, rev_proj.assessment_conflicts);
    assert_eq!(proj.assessments.len(), 4, "got {:?}", proj.assessments);
    let unit = proj
        .assessments
        .iter()
        .find(|a| a.criterion.as_deref() == Some("unit-tests"))
        .unwrap();
    assert_eq!(unit.evidence_refs, vec!["receipt:unit-pass".to_string()]);
    assert!(unit.identity_conflict);
    let sec = proj
        .assessments
        .iter()
        .find(|a| a.criterion.as_deref() == Some("security-audit"))
        .unwrap();
    assert_eq!(sec.evidence_refs, vec!["receipt:sec-fail".to_string()]);
    assert!(sec.identity_conflict);
    let lint_pass = proj
        .assessments
        .iter()
        .find(|a| a.criterion.as_deref() == Some("lint") && a.result == "passed")
        .unwrap();
    assert_eq!(
        lint_pass.evidence_refs,
        vec!["receipt:lint-pass".to_string()]
    );
    assert!(lint_pass.identity_conflict);
    let lint_fail = proj
        .assessments
        .iter()
        .find(|a| a.criterion.as_deref() == Some("lint") && a.result == "failed")
        .unwrap();
    assert_eq!(
        lint_fail.evidence_refs,
        vec!["receipt:lint-fail".to_string()]
    );
    assert!(lint_fail.identity_conflict);

    assert!(proj.assessment_conflicts.iter().any(|c| {
        c.assessment_id == "ass-crit-1" && c.kind == AssessmentConflictKind::CriterionMismatch
    }));
    assert!(proj.assessment_conflicts.iter().any(|c| {
        c.assessment_id == "ass-contra-1" && c.kind == AssessmentConflictKind::ContradictoryVerdict
    }));
}

#[test]
fn assessment_canonical_supersession_and_self_supersession_replay_19() {
    let sha_a = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let created = make_event(
        "int-ass-sup",
        "sp-0",
        1,
        "intent.created",
        SourceType::Pincher,
        "2026-12-14T09:15:00Z",
        json!({ "title": "Canonical assessment supersession" }),
    );
    let initial_fail = make_event(
        "int-ass-sup",
        "sp-1",
        2,
        "assessment.observed",
        SourceType::Pincher,
        "2026-12-14T09:15:01Z",
        json!({
            "assessment_id": "ass-run-1",
            "subject_sha": sha_a,
            "criterion": "integration-suite",
            "kind": "independent_check",
            "result": "failed",
            "applicability": "current",
            "evidence_refs": ["receipt:run-1-fail"]
        }),
    );
    let superseding_pass = make_event(
        "int-ass-sup",
        "sp-2",
        3,
        "assessment.observed",
        SourceType::Pincher,
        "2026-12-14T09:15:02Z",
        json!({
            "assessment_id": "ass-run-2",
            "supersedes_assessment_id": "ass-run-1",
            "subject_sha": sha_a,
            "criterion": "integration-suite",
            "kind": "independent_check",
            "result": "passed",
            "applicability": "current",
            "evidence_refs": ["receipt:run-2-pass"],
            "grants_readiness": true
        }),
    );

    // Forward and reversed incremental arrival order (superseding event arrives BEFORE original!)
    let mut fwd_r = Reducer::new();
    for ev in [
        created.clone(),
        initial_fail.clone(),
        superseding_pass.clone(),
    ] {
        fwd_r.apply(ev);
    }
    let fwd = fwd_r
        .reduce(Vec::<SourceEvent>::new())
        .projections()
        .pop()
        .unwrap();

    let mut rev_r = Reducer::new();
    for ev in [
        created.clone(),
        superseding_pass.clone(),
        initial_fail.clone(),
    ] {
        rev_r.apply(ev);
    }
    let rev = rev_r
        .reduce(Vec::<SourceEvent>::new())
        .projections()
        .pop()
        .unwrap();

    assert_eq!(fwd.assessments, rev.assessments);
    assert!(
        fwd.assessment_conflicts.is_empty(),
        "canonical supersession must NOT emit a false conflict: {:?}",
        fwd.assessment_conflicts
    );
    let a1 = fwd
        .assessments
        .iter()
        .find(|a| a.assessment_id == "ass-run-1")
        .unwrap();
    let a2 = fwd
        .assessments
        .iter()
        .find(|a| a.assessment_id == "ass-run-2")
        .unwrap();
    assert!(a1.superseded);
    assert_eq!(a1.superseded_by.as_deref(), Some("ass-run-2"));
    assert_eq!(a1.evidence_refs, vec!["receipt:run-1-fail".to_string()]);
    assert!(!a2.superseded);
    assert_eq!(a2.evidence_refs, vec!["receipt:run-2-pass".to_string()]);
    assert!(!a2.grants_readiness);

    // Contradictory distinct IDs on same (subject, criterion) WITHOUT supersession -> conflict!
    let unsuperseded = Reducer::new()
        .reduce(vec![
            created.clone(),
            initial_fail,
            make_event(
                "int-ass-sup",
                "sp-3",
                4,
                "assessment.observed",
                SourceType::Pincher,
                "2026-12-14T09:15:03Z",
                json!({
                    "assessment_id": "ass-run-2-nosup",
                    "subject_sha": sha_a,
                    "criterion": "integration-suite",
                    "kind": "independent_check",
                    "result": "passed",
                    "applicability": "current",
                    "evidence_refs": ["receipt:run-2-nosup"]
                }),
            ),
        ])
        .projections()
        .pop()
        .unwrap();
    assert!(
        unsuperseded
            .assessment_conflicts
            .iter()
            .any(|c| { c.kind == AssessmentConflictKind::ContradictoryVerdict })
    );

    // Invalid self-supersession (`supersedes_assessment_id == assessment_id`) -> typed conflict!
    let self_sup = Reducer::new()
        .reduce(vec![
            created,
            make_event(
                "int-ass-sup",
                "sp-4",
                5,
                "assessment.observed",
                SourceType::Pincher,
                "2026-12-14T09:15:04Z",
                json!({
                    "assessment_id": "ass-self-loop",
                    "supersedes_assessment_id": "ass-self-loop",
                    "subject_sha": sha_a,
                    "criterion": "integration-suite",
                    "kind": "independent_check",
                    "result": "passed",
                    "applicability": "current",
                    "evidence_refs": ["receipt:self-loop"]
                }),
            ),
        ])
        .projections()
        .pop()
        .unwrap();
    assert!(self_sup.assessment_conflicts.iter().any(|c| {
        c.assessment_id == "ass-self-loop" && c.kind == AssessmentConflictKind::SelfSupersession
    }));
}

#[test]
fn abstention_without_limitation_stays_visible_as_unresolved_and_distinct_from_failure_19() {
    let cand = "dddddddddddddddddddddddddddddddddddddddd";
    let events = vec![
        make_event(
            "int-abstain",
            "ab-1",
            1,
            "intent.created",
            SourceType::Pincher,
            "2026-12-14T09:20:00Z",
            json!({ "title": "Explicit abstention without free-form limitation" }),
        ),
        make_event(
            "int-abstain",
            "ab-2",
            2,
            "assessment.observed",
            SourceType::Pincher,
            "2026-12-14T09:20:01Z",
            json!({
                "assessment_id": "ass-abstain-silent",
                "subject_sha": cand,
                "criterion": "perf-regression-gate",
                "kind": "independent_check",
                "result": "abstained",
                "applicability": "current",
                "evidence_refs": ["receipt:abstain-1"],
                "limitations": [],
                "grants_readiness": true
            }),
        ),
        make_event(
            "int-abstain",
            "ab-3",
            3,
            "assessment.observed",
            SourceType::Pincher,
            "2026-12-14T09:20:02Z",
            json!({
                "assessment_id": "ass-fail-real",
                "subject_sha": cand,
                "criterion": "schema-compat",
                "kind": "independent_check",
                "result": "failed",
                "applicability": "current",
                "evidence_refs": ["receipt:fail-1"],
                "limitations": [],
                "grants_readiness": true
            }),
        ),
    ];

    let projections = Reducer::new().reduce(events).projections();
    let proj = &projections[0];
    assert!(proj.assessments.iter().all(|a| !a.grants_readiness));
    assert!(!proj.pr_ready);

    let summary = proj.evidence_completion_summary();
    assert!(
        summary
            .unresolved_abstentions
            .iter()
            .any(|a| a.contains("ass-abstain-silent") && a.contains("[ABSTAIN")),
        "unresolved_abstentions must include silent abstention: {:?}",
        summary.unresolved_abstentions
    );
    assert!(
        !summary
            .unresolved_abstentions
            .iter()
            .any(|a| a.contains("ass-fail-real")),
        "observed failure must NOT be placed in unresolved_abstentions"
    );
    assert!(
        summary
            .exclusions_and_limitations
            .iter()
            .any(|l| l.contains("ass-abstain-silent") && l.to_lowercase().contains("abstain")),
        "abstention without free-form limitation must remain visible in summary exclusions: {:?}",
        summary.exclusions_and_limitations
    );
    assert!(
        !summary
            .failed_rejected_retested
            .iter()
            .any(|f| f.contains("ass-abstain-silent")),
        "abstention must remain distinct from observed failure: {:?}",
        summary.failed_rejected_retested
    );
    assert!(
        summary
            .failed_rejected_retested
            .iter()
            .any(|f| f.contains("ass-fail-real")),
        "observed failure must remain in failed_rejected_retested: {:?}",
        summary.failed_rejected_retested
    );

    let mut app = App::new(projections);
    app.monochrome = true;
    app.active_tab = DetailTab::Summary;
    let backend = TestBackend::new(160, 56);
    let mut terminal = Terminal::new(backend).unwrap();

    // Summary view
    app.verbosity = Verbosity::Summary;
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let summary_txt = buffer_text(&terminal);
    assert!(
        summary_txt.contains("ass-abstain-silent"),
        "Summary view must display abstention:\n{summary_txt}"
    );
    assert!(
        summary_txt.contains("Unresolved Abstentions (distinct from observed failures):"),
        "Summary view must label abstentions distinctly:\n{summary_txt}"
    );

    // Detailed view
    app.verbosity = Verbosity::Detailed;
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let detailed_txt = buffer_text(&terminal);
    assert!(
        detailed_txt.contains("ass-abstain-silent") && detailed_txt.contains("[ABSTAIN]"),
        "Detailed view must display abstention:\n{detailed_txt}"
    );
    assert!(
        detailed_txt.contains("grants_readiness=false"),
        "Detailed view must show grants_readiness=false:\n{detailed_txt}"
    );
    assert!(
        detailed_txt.contains("ass-fail-real"),
        "Detailed view must also show observed failure:\n{detailed_txt}"
    );

    // Validation & Proofs detail tab
    app.active_tab = DetailTab::Validation;
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let val_txt = buffer_text(&terminal);
    assert!(
        val_txt.contains("ass-abstain-silent") && val_txt.contains("[ABSTAIN:unresolved]"),
        "Validation detail tab must surface unresolved abstention:\n{val_txt}"
    );
    assert!(
        val_txt.contains("receipt:abstain-1") && val_txt.contains("receipt:fail-1"),
        "Validation detail tab must preserve per-assessment refs:\n{val_txt}"
    );
}

#[test]
fn adjacent_context_renewal_comparison_and_observation_publication_isolate_subjects_19() {
    let sha_a = "1111111111111111111111111111111111111111";
    let sha_b = "2222222222222222222222222222222222222222";
    let base = "0000000000000000000000000000000000000000";

    // 1. Context renewal with same renewal_id across distinct head revisions
    let mut reducer = Reducer::new();
    reducer.apply(make_event(
        "int-adj",
        "aj-0",
        1,
        "intent.created",
        SourceType::Pincher,
        "2026-12-14T09:30:00Z",
        json!({ "title": "Adjacent reducer isolation" }),
    ));
    reducer.apply(make_event(
        "int-adj",
        "aj-1",
        2,
        "context.renewed",
        SourceType::Decapod,
        "2026-12-14T09:30:01Z",
        json!({
            "renewal_id": "ren-shared",
            "reason": "resume",
            "custody_task_id": "task-a",
            "accepted_base_sha": base,
            "worktree_head_sha": sha_a,
            "verified_evidence_refs": ["ref:head-a"]
        }),
    ));
    reducer.apply(make_event(
        "int-adj",
        "aj-2",
        3,
        "context.renewed",
        SourceType::Decapod,
        "2026-12-14T09:30:02Z",
        json!({
            "renewal_id": "ren-shared",
            "reason": "resume",
            "custody_task_id": "task-a",
            "accepted_base_sha": base,
            "worktree_head_sha": sha_b,
            "verified_evidence_refs": ["ref:head-b"]
        }),
    ));

    // 2. Two comparison.bound records with same comparison_id and distinct pair_fingerprints,
    //    followed by ambiguous comparison.citations (missing pair_fingerprint) -> MUST be rejected!
    let side_a = ComparisonSubjectRef::new(
        ComparisonRole::Before,
        "repo:amnion-19",
        sha_a,
        SelectionEntityKind::Intent,
        "int-adj",
        "rev-A",
    );
    let side_b = ComparisonSubjectRef::new(
        ComparisonRole::After,
        "repo:amnion-19",
        sha_b,
        SelectionEntityKind::Intent,
        "int-adj",
        "rev-B",
    );
    let ctx_ab = ComparisonContext::new("cmp-shared", side_a, side_b);
    let side_b_before = ComparisonSubjectRef::new(
        ComparisonRole::Before,
        "repo:amnion-19",
        sha_b,
        SelectionEntityKind::Intent,
        "int-adj",
        "rev-B",
    );
    let side_a_after = ComparisonSubjectRef::new(
        ComparisonRole::After,
        "repo:amnion-19",
        sha_a,
        SelectionEntityKind::Intent,
        "int-adj",
        "rev-A",
    );
    let ctx_ba = ComparisonContext::new("cmp-shared", side_b_before, side_a_after);
    assert_ne!(ctx_ab.pair_fingerprint, ctx_ba.pair_fingerprint);

    reducer.apply(make_event(
        "int-adj",
        "aj-3",
        4,
        "comparison.bound",
        SourceType::Pincher,
        "2026-12-14T09:30:03Z",
        json!({ "comparison_id": "cmp-shared", "question": "A vs B", "context": ctx_ab }),
    ));
    reducer.apply(make_event(
        "int-adj",
        "aj-4",
        5,
        "comparison.bound",
        SourceType::Pincher,
        "2026-12-14T09:30:04Z",
        json!({ "comparison_id": "cmp-shared", "question": "B vs A", "context": ctx_ba }),
    ));
    reducer.apply(make_event(
        "int-adj",
        "aj-5",
        6,
        "comparison.citations",
        SourceType::Pincher,
        "2026-12-14T09:30:05Z",
        json!({
            "comparison_id": "cmp-shared",
            "answer": "Ambiguous answer without fingerprint",
            "citations": [{
                "citation_id": "cit-ambig",
                "side": "after",
                "repo_id": "repo:amnion-19",
                "revision": sha_b,
                "path_or_ref": "src/lib.rs",
                "resolvable": true,
                "superseded": false
            }]
        }),
    ));

    // 3. Observation publication: newer verified receipt must NOT be overwritten by older
    //    out-of-order pending event from a different obligation/commit.
    reducer.apply(make_event(
        "int-adj",
        "aj-6",
        7,
        "observation.publication.verified",
        SourceType::Decapod,
        "2026-12-14T09:30:10Z",
        json!({
            "obligation_id": "obs-new",
            "commit_sha": sha_b,
            "disposition": "verified",
            "coverage": "complete",
            "readback_verified": true,
            "attempt_count": 1,
            "max_attempts": 3,
            "evidence_refs": ["readback:new-b"],
            "observed_at": "2026-12-14T09:30:10Z"
        }),
    ));
    reducer.apply(make_event(
        "int-adj",
        "aj-7",
        8,
        "observation.publication.pending",
        SourceType::Pincher,
        "2026-12-14T09:30:02Z",
        json!({
            "obligation_id": "obs-old",
            "commit_sha": sha_a,
            "disposition": "pending",
            "coverage": "partial",
            "readback_verified": false,
            "attempt_count": 1,
            "max_attempts": 3,
            "evidence_refs": ["checkpoint:old-a"],
            "observed_at": "2026-12-14T09:30:02Z"
        }),
    ));

    let proj = reducer
        .reduce(Vec::<SourceEvent>::new())
        .projections()
        .pop()
        .unwrap();
    assert_eq!(
        proj.context_renewals.len(),
        2,
        "distinct head revisions must not merge verified_evidence_refs under same renewal_id"
    );
    let ren_a = proj
        .context_renewals
        .iter()
        .find(|r| r.worktree_head_sha.as_deref() == Some(sha_a))
        .unwrap();
    assert_eq!(ren_a.verified_evidence_refs, vec!["ref:head-a".to_string()]);
    let ren_b = proj
        .context_renewals
        .iter()
        .find(|r| r.worktree_head_sha.as_deref() == Some(sha_b))
        .unwrap();
    assert_eq!(ren_b.verified_evidence_refs, vec!["ref:head-b".to_string()]);

    // Ambiguous comparison.citations must NOT attach to either pair!
    assert_eq!(proj.comparisons.len(), 2);
    assert!(proj.comparisons.iter().all(|c| c.citations.is_empty()));
    assert!(proj.comparisons.iter().all(|c| c.answer.is_none()));
    assert!(
        proj.diagnostics
            .iter()
            .any(|d| d.contains("ambiguous comparison_id=cmp-shared")),
        "expected ambiguous comparison diagnostic, got {:?}",
        proj.diagnostics
    );

    // Newer verified observation publication preserved without old obligation's refs!
    let obs = proj.observation_publication.as_ref().unwrap();
    assert_eq!(obs.obligation_id, "obs-new");
    assert_eq!(obs.disposition, ObservationPublicationDisposition::Verified);
    assert_eq!(obs.evidence_refs, vec!["readback:new-b".to_string()]);
}

#[test]
fn decapod_0193_observe_supervisory_enriches_material_decisions_and_genuine_external_blockers_without_approval_inbox_19()
 {
    let cand = "956124b2b8d298517bfcfd242963adb48bfd8d01";
    // Exact `decapod.observe-supervisory.v1` JSON shape emitted by Decapod 0.193.0 (#2053 / #2054).
    let supervisory_json = json!({
        "schema_version": "decapod.observe.v1",
        "projection_schema_version": "decapod.observe-supervisory.v1",
        "read_only": true,
        "authoritative": false,
        "no_fabricated_causal_links": true,
        "no_human_cli_instructions": true,
        "snapshot": {
            "snapshot_id": "sha256:sup_snap_0193",
            "worktree": {
                "branch": "agent/wave2/verify-19",
                "head_commit": cand
            },
            "baseline": {
                "pinned_commit": "1111111111111111111111111111111111111111"
            }
        },
        "material_decisions": [
            {
                "decision_id": "dec-2053-01",
                "summary": "Selected zero-dependency TOML manifest parser to keep binary hermetic",
                "evidence_refs": ["src/fleet.rs"]
            }
        ],
        "assumption_proof_delta": {
            "assump-offline-graceful": {
                "summary": "Verified graceful CapabilityUnavailable fallback when observe.group.* absent",
                "status": "verified"
            }
        },
        "actionable_human_dependencies": [
            {
                "dependency_id": "dep-routine-filtered",
                "routine_admin": true,
                "question": "Should be ignored as routine admin"
            },
            {
                "dependency_id": "dep-2054-ext-cred",
                "dependency_class": "external_authority",
                "question": "Grant release signing secret in external CI vault",
                "why_agent_cannot_settle": "External vault credential requires human org owner"
            }
        ],
        "autonomous_progress": {
            "no_mandatory_in_scope_human_approvals": true,
            "autonomously_resolvable_count": 2,
            "independent_proof_pending_count": 1,
            "genuine_external_prerequisite_count": 1,
            "verified_completion_count": 0
        },
        "epistemic_summary": {
            "unknowns": [
                {
                    "code": "baseline_not_specified",
                    "summary": "No prior observation baseline supplied; delta is unavailable rather than empty."
                }
            ]
        }
    });

    let (sup_events, sup_diags) = synthesize_from_supervisory_output(
        &supervisory_json,
        "int-sup-19",
        "repo:amnion-19",
        "2026-12-15T19:50:00Z",
    );
    // 1 material decision + 1 assumption delta + 1 genuine external blocker (routine_admin filtered!)
    assert_eq!(sup_events.len(), 3, "got {:?}", sup_events);
    assert!(
        sup_diags
            .iter()
            .any(|d| d.contains("baseline_not_specified"))
    );

    let mut all_events = vec![make_event(
        "int-sup-19",
        "sup-0",
        1,
        "intent.created",
        SourceType::Pincher,
        "2026-12-15T19:49:00Z",
        json!({ "title": "Verify #19 against Decapod 0.193.0 observe.supervisory" }),
    )];
    all_events.extend(sup_events);

    let proj = Reducer::new()
        .reduce(all_events)
        .projections()
        .pop()
        .expect("projection");
    assert_eq!(proj.attention, Attention::ExternalBlocker);
    assert!(!proj.pr_ready);
    assert!(
        proj.progress_observations
            .iter()
            .all(|p| !p.grants_readiness)
    );
    assert!(
        proj.progress_observations
            .iter()
            .any(|p| p.summary.contains("zero-dependency TOML"))
    );
    let summary = proj.evidence_completion_summary();
    assert_eq!(
        summary.activity_class,
        QuietActivityClass::ExternalPrerequisite
    );
    assert!(
        summary
            .next_action
            .as_deref()
            .unwrap_or("")
            .contains("release signing secret")
    );
    assert!(
        !summary
            .next_action
            .as_deref()
            .unwrap_or("")
            .contains("routine admin")
    );
}
