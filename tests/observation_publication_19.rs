use amnion::app::{App, DetailTab};
use amnion::events::{
    ObservationCoverageStatus, ObservationPublicationDisposition, PINCHER_HOST_SCHEMA_V1,
    SourceEvent, SourceFreshness, SourceType,
};
use amnion::projection::{Attention, AuthoritativeProofState, Reducer};
use amnion::ui;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;

fn make_event(
    event_id: &str,
    sequence: u64,
    event_type: &str,
    source_type: SourceType,
    timestamp: &str,
    payload: serde_json::Value,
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
        "intent_id": "intent-obs-19",
        "run_id": "run-obs-19",
        "payload": payload,
    });
    SourceEvent::from_json(&raw.to_string()).expect("valid source event")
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
fn observation_publication_stays_separate_from_proof_and_survives_out_of_order_recovery_19() {
    let created = make_event(
        "evt-1",
        1,
        "intent.created",
        SourceType::Pincher,
        "2026-12-13T14:00:00Z",
        json!({ "title": "Continuous observation continuity" }),
    );
    let pending = make_event(
        "evt-2",
        2,
        "observation.publication.pending",
        SourceType::Pincher,
        "2026-12-13T14:00:05Z",
        json!({
            "obligation_id": "obs_19_001",
            "repo_id": "org-1/repo-1",
            "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "tree_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "disposition": "pending",
            "coverage": "partial",
            "readback_verified": false,
            "attempt_count": 1,
            "max_attempts": 3,
            "evidence_refs": ["checkpoint:ckpt-19-a"]
        }),
    );
    let unverified_claim = make_event(
        "evt-3",
        3,
        "observation.publication.verified",
        SourceType::Pincher,
        "2026-12-13T14:00:08Z",
        json!({
            "obligation_id": "obs_19_001",
            "repo_id": "org-1/repo-1",
            "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "disposition": "verified",
            "coverage": "partial",
            "readback_verified": false,
            "attempt_count": 1,
            "max_attempts": 3,
            "evidence_refs": ["upload:u-1"]
        }),
    );
    let recovered = make_event(
        "evt-4",
        4,
        "observation.publication.recovered",
        SourceType::Decapod,
        "2026-12-13T14:00:15Z",
        json!({
            "obligation_id": "obs_19_001",
            "repo_id": "org-1/repo-1",
            "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "tree_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "predecessor_sha": "9999999999999999999999999999999999999999",
            "disposition": "recovered",
            "coverage": "complete",
            "readback_verified": true,
            "attempt_count": 2,
            "max_attempts": 3,
            "evidence_refs": ["readback:rb-19-ok"]
        }),
    );

    // 1. Anti-overclaim: verified event without readback_verified=true downgrades to PublishedUnverified.
    let unverified_proj = Reducer::new()
        .reduce(vec![created.clone(), unverified_claim.clone()])
        .projections()
        .pop()
        .unwrap();
    let obs_unverified = unverified_proj.observation_publication.as_ref().unwrap();
    assert_eq!(
        obs_unverified.disposition,
        ObservationPublicationDisposition::PublishedUnverified
    );
    assert!(!obs_unverified.readback_verified);
    assert!(!unverified_proj.pr_ready);
    assert_eq!(
        unverified_proj.proof_state,
        AuthoritativeProofState::Incomplete
    );

    // 2. Out-of-order replay: recovered arrives BEFORE pending; recovered + both evidence refs survive.
    let out_of_order = Reducer::new()
        .reduce(vec![
            created.clone(),
            recovered.clone(),
            pending.clone(),
            unverified_claim.clone(),
        ])
        .projections()
        .pop()
        .unwrap();
    let obs = out_of_order.observation_publication.as_ref().unwrap();
    assert_eq!(
        obs.disposition,
        ObservationPublicationDisposition::Recovered
    );
    assert!(obs.readback_verified);
    assert_eq!(obs.coverage, ObservationCoverageStatus::Complete);
    assert!(obs.evidence_refs.iter().any(|r| r == "readback:rb-19-ok"));
    assert!(
        obs.evidence_refs
            .iter()
            .any(|r| r == "checkpoint:ckpt-19-a")
    );
    // Strictly separate from proof/PR readiness and NEVER creates a human approval inbox.
    assert!(!out_of_order.pr_ready);
    assert_eq!(
        out_of_order.proof_state,
        AuthoritativeProofState::Incomplete
    );
    assert_eq!(out_of_order.attention, Attention::None);
    assert_eq!(
        out_of_order.session_summary().observation_publication,
        Some(obs.clone())
    );

    // 3. UI renders distinct Observation Publication badges separately from Proof in Summary & Validation tabs.
    let projections = Reducer::new()
        .reduce(vec![created, pending, recovered])
        .projections();
    let mut app = App::new(projections);
    app.monochrome = true;
    app.detail_open = true;
    let backend = TestBackend::new(140, 42);
    let mut terminal = Terminal::new(backend).unwrap();

    // Summary tab
    app.active_tab = DetailTab::Summary;
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let summary_txt = buffer_text(&terminal);
    assert!(
        summary_txt.contains("[OBS:REC]"),
        "Summary must render distinct monochrome observation badge: {summary_txt}"
    );
    assert!(
        summary_txt.contains("coverage=complete"),
        "Summary must render coverage status: {summary_txt}"
    );

    // Validation & Proofs tab
    app.active_tab = DetailTab::Validation;
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let proofs_txt = buffer_text(&terminal);
    assert!(
        proofs_txt.contains("Observation Publication (separate from proof): [OBS:REC]"),
        "Validation tab must show observation publication separately from proof: {proofs_txt}"
    );
    assert!(
        proofs_txt.contains("readback:rb-19-ok"),
        "Validation tab must show preserved evidence refs: {proofs_txt}"
    );
}

#[test]
fn observation_publication_preserves_stale_unsupported_and_failed_distinctions_19() {
    let created = make_event(
        "evt-f1",
        1,
        "intent.created",
        SourceType::Pincher,
        "2026-12-13T14:05:00Z",
        json!({ "title": "Degraded observation coverage" }),
    );
    let failed = make_event(
        "evt-f2",
        2,
        "observation.publication.failed",
        SourceType::Decapod,
        "2026-12-13T14:05:10Z",
        json!({
            "obligation_id": "obs_19_fail",
            "commit_sha": "dddddddddddddddddddddddddddddddddddddddd",
            "disposition": "failed",
            "coverage": "stale",
            "readback_verified": false,
            "attempt_count": 3,
            "max_attempts": 3,
            "reason_code": "OBSERVATION_READBACK_UNSUPPORTED",
            "evidence_refs": ["attempt:3"]
        }),
    );

    let proj = Reducer::new()
        .reduce(vec![created, failed])
        .projections()
        .pop()
        .unwrap();
    let obs = proj.observation_publication.as_ref().unwrap();
    assert_eq!(obs.disposition, ObservationPublicationDisposition::Failed);
    assert_eq!(obs.disposition.text_badge(), "[OBS:FAIL]");
    assert_eq!(obs.coverage, ObservationCoverageStatus::Stale);
    assert!(!obs.readback_verified);
    assert_eq!(
        obs.reason_code.as_deref(),
        Some("OBSERVATION_READBACK_UNSUPPORTED")
    );
    assert_eq!(proj.freshness, SourceFreshness::Fresh);
}
