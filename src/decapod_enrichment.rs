use crate::events::{SourceEvent, SourceFreshness, SourceType, normalize_timestamp, now_iso8601};
use crate::pincher_adapter::canonical_repo_id;
use crate::projection::IntentProjection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct DecapodEnrichmentConfig {
    pub repo: PathBuf,
    pub decapod_bin: Option<PathBuf>,
}

impl DecapodEnrichmentConfig {
    pub fn for_repo(repo: impl Into<PathBuf>) -> Self {
        Self {
            repo: repo.into(),
            decapod_bin: std::env::var_os("DECAPOD_BIN").map(PathBuf::from),
        }
    }

    pub fn with_decapod_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.decapod_bin = Some(bin.into());
        self
    }

    fn effective_bin(&self) -> PathBuf {
        self.decapod_bin
            .clone()
            .or_else(|| std::env::var_os("DECAPOD_BIN").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("decapod"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecapodSourceMode {
    CliRpc,
    GovernanceFileFallback,
    Unavailable,
}

impl DecapodSourceMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::CliRpc => "Decapod CLI RPC (read-only)",
            Self::GovernanceFileFallback => "Decapod governance.json fallback (read-only)",
            Self::Unavailable => "Decapod unavailable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecapodEnrichmentReport {
    pub events: Vec<SourceEvent>,
    pub freshness: SourceFreshness,
    pub source_mode: DecapodSourceMode,
    pub diagnostics: Vec<String>,
}

/// Strictly read-only Decapod authority enrichment adapter.
///
/// Queries Decapod via `rpc --op observe.workspace`, `observe.timeline`, and
/// `state.resolve`, falling back to read-only inspection of `.decapod/governance.json`
/// and `.decapod/data/decapod.db` presence when the CLI is unavailable.
/// Never mutates `.decapod/` state.
#[derive(Debug, Clone)]
pub struct DecapodEnrichmentAdapter {
    config: DecapodEnrichmentConfig,
}

impl DecapodEnrichmentAdapter {
    pub fn new(config: DecapodEnrichmentConfig) -> Self {
        Self { config }
    }

    pub fn enrich(&self, existing: &[IntentProjection]) -> DecapodEnrichmentReport {
        let bin = self.config.effective_bin();
        let workspace_rpc = run_decapod_rpc(&bin, &self.config.repo, "observe.workspace");
        let timeline_rpc = run_decapod_rpc(&bin, &self.config.repo, "observe.timeline");
        let state_rpc = run_decapod_rpc(&bin, &self.config.repo, "state.resolve");

        if workspace_rpc.is_ok() || state_rpc.is_ok() || timeline_rpc.is_ok() {
            let mut diagnostics = Vec::new();
            if let Err(err) = &workspace_rpc {
                diagnostics.push(format!("observe.workspace unavailable: {err}"));
            }
            if let Err(err) = &timeline_rpc {
                diagnostics.push(format!("observe.timeline unavailable: {err}"));
            }
            if let Err(err) = &state_rpc {
                diagnostics.push(format!("state.resolve unavailable: {err}"));
            }

            let mut report = synthesize_from_rpc_outputs(
                workspace_rpc.ok().as_ref(),
                timeline_rpc.ok().as_ref(),
                state_rpc.ok().as_ref(),
                existing,
                &now_iso8601(),
            );
            let repo_id = canonical_repo_id(&self.config.repo);
            for event in &mut report.events {
                if event.repo_id.is_none() {
                    event.repo_id = Some(repo_id.clone());
                }
            }
            report.diagnostics.extend(diagnostics);
            return report;
        }

        // CLI unavailable: attempt strictly read-only fallback on `.decapod/governance.json`.
        let cli_error = workspace_rpc
            .err()
            .or_else(|| state_rpc.err())
            .unwrap_or_else(|| "Decapod CLI unavailable".to_string());

        let gov_path = self.config.repo.join(".decapod/governance.json");
        let db_path = self.config.repo.join(".decapod/data/decapod.db");
        if gov_path.is_file() {
            match fs::read_to_string(&gov_path) {
                Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                    Ok(doc) => {
                        let mut report = synthesize_from_governance_json(
                            &doc,
                            db_path.is_file(),
                            existing,
                            &now_iso8601(),
                        );
                        let repo_id = canonical_repo_id(&self.config.repo);
                        for event in &mut report.events {
                            if event.repo_id.is_none() {
                                event.repo_id = Some(repo_id.clone());
                            }
                        }
                        report.diagnostics.push(format!(
                            "Decapod CLI unavailable ({cli_error}); used read-only governance.json fallback"
                        ));
                        return report;
                    }
                    Err(err) => {
                        return unavailable_report(format!(
                            "Decapod CLI unavailable ({cli_error}) and .decapod/governance.json is unreadable JSON: {err}"
                        ));
                    }
                },
                Err(err) => {
                    return unavailable_report(format!(
                        "Decapod CLI unavailable ({cli_error}) and cannot read .decapod/governance.json: {err}"
                    ));
                }
            }
        }

        unavailable_report(format!(
            "Decapod authority unavailable: {cli_error} (and no .decapod/governance.json present)"
        ))
    }
}

fn unavailable_report(reason: String) -> DecapodEnrichmentReport {
    DecapodEnrichmentReport {
        events: Vec::new(),
        freshness: SourceFreshness::Unavailable {
            reason: reason.clone(),
        },
        source_mode: DecapodSourceMode::Unavailable,
        diagnostics: vec![reason],
    }
}

fn run_decapod_rpc(bin: &Path, repo: &Path, op: &str) -> Result<Value, String> {
    let output = Command::new(bin)
        .current_dir(repo)
        .arg("rpc")
        .arg("--op")
        .arg(op)
        .output()
        .map_err(|err| format!("failed to run {} rpc --op {op}: {err}", bin.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "decapod rpc --op {op} exited {:?}: {}",
            output.status.code(),
            if stderr.is_empty() {
                "no stderr".to_string()
            } else {
                stderr
            }
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(stdout.trim())
        .map_err(|err| format!("invalid JSON from decapod rpc --op {op}: {err}"))?;
    if parsed.get("success").and_then(Value::as_bool) == Some(false) {
        let msg = parsed
            .get("error")
            .and_then(|e| e.get("message").or(Some(e)))
            .map(Value::to_string)
            .unwrap_or_else(|| "rpc returned success=false".to_string());
        return Err(msg);
    }
    Ok(parsed)
}

/// Pure reconciliation synthesizer from Decapod read-only RPC responses.
pub fn synthesize_from_rpc_outputs(
    observe_workspace: Option<&Value>,
    observe_timeline: Option<&Value>,
    state_resolve: Option<&Value>,
    existing: &[IntentProjection],
    observed_at_iso: &str,
) -> DecapodEnrichmentReport {
    let mut events = Vec::new();
    let mut diagnostics = Vec::new();
    let mut freshness = SourceFreshness::Fresh;

    let ws_result = observe_workspace.and_then(|v| v.get("result"));
    let tl_result = observe_timeline.and_then(|v| v.get("result"));
    let st_resolution = state_resolve
        .and_then(|v| v.get("result"))
        .and_then(|r| r.get("resolution"));

    let raw_intent_id = ws_result
        .and_then(|r| r.pointer("/evolution/intent_lineage/intent_id"))
        .and_then(Value::as_str)
        .or_else(|| {
            st_resolution
                .and_then(|r| r.pointer("/custody/intent_id"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            tl_result
                .and_then(|r| r.pointer("/entries/0/intent_id"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let todo_id = tl_result
        .and_then(|r| r.pointer("/entries/0/task_id"))
        .and_then(Value::as_str)
        .or_else(|| {
            st_resolution
                .and_then(|r| r.pointer("/identity/task_id"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let run_id = st_resolution
        .and_then(|r| r.pointer("/identity/run_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let session_id = st_resolution
        .and_then(|r| {
            r.pointer("/identity/session_id")
                .or_else(|| r.pointer("/custody/session_id"))
                .or_else(|| r.pointer("/custody/decapod_session_id"))
        })
        .and_then(Value::as_str)
        .or_else(|| {
            ws_result
                .and_then(|r| {
                    r.pointer("/snapshot/session_id")
                        .or_else(|| r.pointer("/evolution/session_id"))
                })
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let title = ws_result
        .and_then(|r| r.pointer("/evolution/intent_lineage/refined_intent"))
        .and_then(Value::as_str)
        .or_else(|| {
            ws_result
                .and_then(|r| r.pointer("/evolution/intent_lineage/original_intent"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            st_resolution
                .and_then(|r| r.pointer("/custody/refined_intent"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let target_intent_id = resolve_target_intent_id(
        raw_intent_id.as_deref(),
        todo_id.as_deref(),
        run_id.as_deref(),
        existing,
    );

    let Some(intent_id) = target_intent_id else {
        diagnostics.push("Decapod RPC returned no active intent_id".to_string());
        return DecapodEnrichmentReport {
            events,
            freshness: SourceFreshness::Unknown,
            source_mode: DecapodSourceMode::CliRpc,
            diagnostics,
        };
    };

    let receipt_ts = observe_workspace
        .and_then(|v| v.pointer("/receipt/timestamp"))
        .and_then(Value::as_str)
        .and_then(normalize_timestamp)
        .or_else(|| {
            state_resolve
                .and_then(|v| v.pointer("/receipt/timestamp"))
                .and_then(Value::as_str)
                .and_then(normalize_timestamp)
        })
        .unwrap_or_else(|| observed_at_iso.to_string());

    let commit_sha = ws_result
        .and_then(|r| r.pointer("/snapshot/worktree/head_commit"))
        .and_then(Value::as_str)
        .or_else(|| {
            tl_result
                .and_then(|r| r.pointer("/snapshot/worktree/head_commit"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            tl_result
                .and_then(|r| r.pointer("/snapshot/baseline/pinned_commit"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let branch = ws_result
        .and_then(|r| r.pointer("/snapshot/worktree/branch"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let accepted_rev = tl_result
        .and_then(|r| r.pointer("/snapshot/baseline/pinned_commit"))
        .and_then(Value::as_str)
        .or_else(|| {
            ws_result
                .and_then(|r| r.pointer("/snapshot/baseline/pinned_commit"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned)
        .or_else(|| commit_sha.clone());

    let repo_id = ws_result
        .and_then(|r| r.pointer("/snapshot/repository/id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            ws_result
                .and_then(|r| r.pointer("/snapshot/repository/root"))
                .and_then(Value::as_str)
                .map(|root| canonical_repo_id(Path::new(root)))
        });

    let workspace_path = ws_result
        .and_then(|r| r.pointer("/snapshot/worktree/path"))
        .and_then(Value::as_str)
        .or_else(|| {
            ws_result
                .and_then(|r| r.pointer("/snapshot/repository/root"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let touched_files: Vec<String> = ws_result
        .and_then(|r| r.pointer("/inventory/entries"))
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|e| e.get("path").and_then(Value::as_str))
                .filter(|p| !p.starts_with(".decapod/"))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    // 1. If no existing projection knows this intent yet, emit `intent.created` with title.
    if !existing.iter().any(|p| p.intent_id == intent_id)
        && let Some(ref title_text) = title
    {
        let mut created = SourceEvent::new(
            format!("decapod-intent-{intent_id}"),
            "intent.created",
            &receipt_ts,
            SourceType::Decapod,
            &intent_id,
        )
        .with_transport("decapod/rpc")
        .with_payload(json!({ "title": title_text }));
        if let Some(ref tid) = todo_id {
            created = created.with_todo(tid);
        }
        if let Some(ref rid) = run_id {
            created = created.with_run(rid);
        }
        if let Some(ref sid) = session_id {
            created = created.with_session(sid);
        }
        if let Some(ref repo) = repo_id {
            created = created.with_repo_id(repo);
        }
        events.push(created);
    }

    // 2. Context / custody enrichment from Decapod.
    let mut context_payload = serde_json::Map::new();
    if let Some(ref ws) = workspace_path {
        context_payload.insert("workspace".to_string(), json!(ws));
        context_payload.insert("workspace_known".to_string(), json!(true));
    }
    if let Some(ref br) = branch {
        context_payload.insert("branch".to_string(), json!(br));
    }
    if let Some(ref sha) = commit_sha {
        context_payload.insert("commit_sha".to_string(), json!(sha));
    }
    if !touched_files.is_empty() {
        context_payload.insert("touched_files".to_string(), json!(touched_files));
    }
    if let Some(ref raw_id) = raw_intent_id {
        context_payload.insert("decapod_intent_id".to_string(), json!(raw_id));
    }
    context_payload.insert(
        "summary".to_string(),
        json!("Decapod custody context reconciled"),
    );

    let mut ctx_event = SourceEvent::new(
        format!("decapod-ctx-{intent_id}-{receipt_ts}"),
        "context.resolved",
        &receipt_ts,
        SourceType::Decapod,
        &intent_id,
    )
    .with_transport("decapod/rpc")
    .with_payload(Value::Object(context_payload));
    if let Some(ref rid) = repo_id {
        ctx_event = ctx_event.with_repo_id(rid);
    }
    if let Some(ref rev) = accepted_rev {
        ctx_event = ctx_event.with_accepted_rev(rev);
    }
    if let Some(ref br) = branch {
        ctx_event = ctx_event.with_workspace_branch(br);
    }
    if let Some(ref tid) = todo_id {
        ctx_event = ctx_event.with_todo(tid);
    }
    if let Some(ref rid) = run_id {
        ctx_event = ctx_event.with_run(rid);
    }
    if let Some(ref sid) = session_id {
        ctx_event = ctx_event.with_session(sid);
    }
    if let Some(ref sha) = commit_sha {
        ctx_event = ctx_event.with_candidate_sha(sha);
    }
    events.push(ctx_event);

    // 3. Validation receipt enrichment from `observe.workspace` or `state.resolve`.
    let receipt = ws_result
        .and_then(|r| r.pointer("/evolution/validation_receipt"))
        .or_else(|| st_resolution.and_then(|r| r.pointer("/validation/validation_receipt")));

    if let Some(vr) = receipt
        && vr.get("present").and_then(Value::as_bool) == Some(true)
    {
        let integrity_valid = vr
            .get("integrity_valid")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let forged = vr
            .get("forged_or_tampered")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let revoked = vr.get("revoked").and_then(Value::as_bool).unwrap_or(false);
        let stale_vs_head = vr
            .get("stale_vs_head")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let fail_count = vr.get("fail_count").and_then(Value::as_u64).unwrap_or(0);
        let pass_count = vr.get("pass_count").and_then(Value::as_u64).unwrap_or(0);
        let validation_id = vr
            .get("receipt_id")
            .or_else(|| vr.get("validation_id"))
            .and_then(Value::as_str)
            .unwrap_or("decapod-validation-receipt");

        if revoked {
            let mut rev_event = SourceEvent::new(
                format!("decapod-val-revoked-{intent_id}-{validation_id}"),
                "validation.revoked",
                &receipt_ts,
                SourceType::Decapod,
                &intent_id,
            )
            .with_transport("decapod/rpc")
            .with_receipt_id(validation_id)
            .with_payload(json!({
                "receipt_id": validation_id,
                "reason": "Decapod validation receipt was revoked",
            }));
            if let Some(ref rid) = repo_id {
                rev_event = rev_event.with_repo_id(rid);
            }
            if let Some(ref sid) = session_id {
                rev_event = rev_event.with_session(sid);
            }
            events.push(rev_event);
        } else if forged || !integrity_valid || fail_count > 0 {
            let mut errors = Vec::new();
            if forged {
                errors.push("Decapod validation receipt flagged forged_or_tampered".to_string());
            }
            if !integrity_valid {
                errors.push("Decapod validation receipt integrity check failed".to_string());
            }
            if fail_count > 0 {
                errors.push(format!(
                    "Decapod validation reported {fail_count} failure(s)"
                ));
            }
            let mut payload = json!({
                "validation_id": validation_id,
                "errors": errors,
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-val-fail-{intent_id}-{validation_id}"),
                    "validation.failed",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else if stale_vs_head {
            freshness = SourceFreshness::Stale { age_seconds: 1 };
            diagnostics.push(
                "Decapod validation receipt is stale_vs_head; re-validation required".to_string(),
            );
            let mut payload = json!({
                "validation_id": validation_id,
                "proof_state": "historical",
                "stale_vs_head": true,
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-val-hist-{intent_id}-{validation_id}"),
                    "proof.historical",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else if pass_count > 0 {
            let mut payload = json!({
                "validation_id": validation_id,
                "gate": "decapod-validate",
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-val-pass-{intent_id}-{validation_id}"),
                    "validation.passed",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );

            // Emit canonical `validation.receipt` ONLY when the Decapod receipt explicitly
            // asserts verified + publication_ready alongside a candidate_sha.
            let verified = vr
                .get("verified")
                .and_then(Value::as_bool)
                .unwrap_or(integrity_valid);
            let publication_ready = vr
                .get("publication_ready")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let candidate_sha = vr
                .get("candidate_sha")
                .or_else(|| vr.get("commit_sha"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| commit_sha.clone());
            if publication_ready
                && let Some(cand_sha) = candidate_sha
                && !cand_sha.trim().is_empty()
            {
                let mut rcpt_payload = json!({
                    "receipt_id": validation_id,
                    "verified": verified,
                    "publication_ready": true,
                    "candidate_sha": cand_sha,
                });
                if let Some(ref head_sha) = commit_sha {
                    rcpt_payload["head_sha"] = json!(head_sha);
                }
                if let Some(ref rev) = accepted_rev {
                    rcpt_payload["accepted_rev"] = json!(rev);
                }
                if let Some(ref rid) = repo_id {
                    rcpt_payload["repo_id"] = json!(rid);
                }
                if let Some(ref sid) = session_id {
                    rcpt_payload["session_id"] = json!(sid);
                }
                if let Some(sha256) = vr.get("receipt_sha256").and_then(Value::as_str) {
                    rcpt_payload["receipt_sha256"] = json!(sha256);
                }
                let mut rcpt_event = SourceEvent::new(
                    format!("decapod-val-rcpt-{intent_id}-{validation_id}"),
                    "validation.receipt",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_candidate_sha(&cand_sha)
                .with_receipt_id(validation_id)
                .with_payload(rcpt_payload);
                if let Some(ref rid) = repo_id {
                    rcpt_event = rcpt_event.with_repo_id(rid);
                }
                if let Some(ref sid) = session_id {
                    rcpt_event = rcpt_event.with_session(sid);
                }
                if let Some(ref rev) = accepted_rev {
                    rcpt_event = rcpt_event.with_accepted_rev(rev);
                }
                events.push(rcpt_event);
            }
        }
    } else if ws_result
        .and_then(|r| r.pointer("/fleet_summary/stale_source_detected"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        diagnostics.push("Decapod reported stale_source_detected in workspace".to_string());
    }

    // 4. Proof states enrichment from `state.resolve`.
    if let Some(proof_states) = st_resolution
        .and_then(|r| r.pointer("/proof/proof_states"))
        .and_then(Value::as_array)
        && !proof_states.is_empty()
    {
        let mut any_failed = false;
        let mut any_historical = false;
        let mut any_claimed_unverified = false;
        let mut all_passed = true;
        let mut errors = Vec::new();
        for ps in proof_states {
            let status = ps
                .get("status")
                .or_else(|| ps.get("state"))
                .and_then(Value::as_str)
                .unwrap_or("pending")
                .to_lowercase();
            match status.as_str() {
                "passed" | "verified" | "verified_current" => {}
                "historical" | "superseded" | "stale_vs_head" => {
                    any_historical = true;
                    all_passed = false;
                }
                "claimed_unverified" => {
                    any_claimed_unverified = true;
                    all_passed = false;
                }
                "failed" | "rejected" | "blocked" => {
                    any_failed = true;
                    all_passed = false;
                    let detail = ps
                        .get("reason")
                        .or_else(|| ps.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("proof failed");
                    errors.push(detail.to_string());
                }
                _ => {
                    all_passed = false;
                }
            }
        }
        let proof_id = format!("decapod-proof-{intent_id}");
        if any_failed {
            let mut payload = json!({
                "proof_id": proof_id,
                "proof_state": "blocked",
                "errors": errors,
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-fail-{intent_id}-{receipt_ts}"),
                    "proof.failed",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else if any_historical {
            let mut payload = json!({
                "proof_id": proof_id,
                "proof_state": "historical",
                "stale_vs_head": true,
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-hist-{intent_id}-{receipt_ts}"),
                    "proof.historical",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else if any_claimed_unverified {
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-claimed-{intent_id}-{receipt_ts}"),
                    "proof.pending",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(json!({
                    "proof_id": proof_id,
                    "proof_state": "claimed_unverified",
                })),
            );
        } else if all_passed {
            let mut payload = json!({
                "proof_id": proof_id,
                "proof_state": "verified_current",
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-pass-{intent_id}-{receipt_ts}"),
                    "proof.verified",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else {
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-pending-{intent_id}-{receipt_ts}"),
                    "proof.pending",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(json!({
                    "proof_id": proof_id,
                    "proof_state": "incomplete",
                })),
            );
        }
    }

    // 5. Blockers from `state.resolve` classified truthfully without approval routing.
    if let Some(blockers) = st_resolution
        .and_then(|r| r.get("blockers"))
        .and_then(Value::as_array)
    {
        for (idx, blocker) in blockers.iter().enumerate() {
            let cause = blocker
                .as_str()
                .map(str::to_owned)
                .or_else(|| {
                    blocker
                        .get("reason")
                        .or_else(|| blocker.get("message"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| blocker.to_string());
            let kind = blocker
                .get("kind")
                .or_else(|| blocker.get("category"))
                .or_else(|| blocker.get("blocker_kind"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let is_external = blocker.get("external").and_then(Value::as_bool) == Some(true)
                || matches!(
                    kind.as_str(),
                    "external"
                        | "external_blocker"
                        | "external_prerequisite"
                        | "credentials"
                        | "access_denied"
                        | "missing_dependency"
                        | "upstream_unavailable"
                );
            let is_denied = matches!(
                kind.as_str(),
                "denied"
                    | "denied_or_invalid_operation"
                    | "policy_denied"
                    | "invalid_operation"
                    | "contract_weakening"
            );
            let is_repair = matches!(
                kind.as_str(),
                "autonomous_repair" | "remediation" | "contract_evolution"
            );
            let (ev_type, payload) = if is_external {
                (
                    "external.blocker",
                    json!({
                        "blocker_id": blocker.get("id").and_then(Value::as_str).unwrap_or(&format!("ext-{idx}")),
                        "kind": if kind.is_empty() { "external_prerequisite" } else { kind.as_str() },
                        "prerequisite": blocker.get("prerequisite").and_then(Value::as_str).unwrap_or(&cause),
                        "reason": cause,
                    }),
                )
            } else if is_denied {
                (
                    "operation.denied",
                    json!({
                        "action": if kind.is_empty() { "policy.denied" } else { kind.as_str() },
                        "reason": cause,
                    }),
                )
            } else if is_repair {
                ("remediation.started", json!({ "summary": cause }))
            } else {
                ("blocked", json!({ "cause": cause }))
            };
            let mut ev = SourceEvent::new(
                format!("decapod-blocker-{intent_id}-{idx}"),
                ev_type,
                &receipt_ts,
                SourceType::Decapod,
                &intent_id,
            )
            .with_transport("decapod/rpc")
            .with_payload(payload);
            if let Some(ref rid) = repo_id {
                ev = ev.with_repo_id(rid);
            }
            if let Some(ref sid) = session_id {
                ev = ev.with_session(sid);
            }
            events.push(ev);
        }
    }

    for ev in &mut events {
        if ev.repo_id.is_none() {
            ev.repo_id = repo_id.clone();
        }
        if ev.decapod_session_id.is_none() {
            ev.decapod_session_id = session_id.clone();
        }
        if ev.accepted_rev.is_none() {
            ev.accepted_rev = accepted_rev.clone();
        }
        if ev.candidate_sha.is_none() {
            ev.candidate_sha = commit_sha.clone();
        }
        if ev.run_id.is_none() {
            ev.run_id = run_id.clone();
        }
    }

    DecapodEnrichmentReport {
        events,
        freshness,
        source_mode: DecapodSourceMode::CliRpc,
        diagnostics,
    }
}

/// Strictly read-only fallback synthesizer from `.decapod/governance.json`.
pub fn synthesize_from_governance_json(
    doc: &Value,
    has_sqlite_db: bool,
    existing: &[IntentProjection],
    observed_at_iso: &str,
) -> DecapodEnrichmentReport {
    let mut events = Vec::new();
    let mut diagnostics = Vec::new();

    if !has_sqlite_db {
        diagnostics.push(
            ".decapod/data/decapod.db not found; governance.json fallback only provides local document context"
                .to_string(),
        );
    }

    let raw_intent_id = doc
        .pointer("/sections/trajectory/intent_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let todo_id = doc
        .pointer("/sections/trajectory/task_id")
        .and_then(Value::as_str)
        .or_else(|| {
            doc.pointer("/sections/plan/todo_ids/0")
                .and_then(Value::as_str)
        })
        .map(str::to_owned);
    let run_id = doc
        .pointer("/sections/trajectory/run_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let title = doc
        .pointer("/sections/plan/title")
        .or_else(|| doc.pointer("/sections/plan/intent"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let updated_at = doc
        .pointer("/sections/plan/updated_at")
        .and_then(Value::as_str)
        .and_then(normalize_timestamp)
        .unwrap_or_else(|| observed_at_iso.to_string());

    let Some(intent_id) = resolve_target_intent_id(
        raw_intent_id.as_deref(),
        todo_id.as_deref(),
        run_id.as_deref(),
        existing,
    ) else {
        return DecapodEnrichmentReport {
            events,
            freshness: SourceFreshness::Unknown,
            source_mode: DecapodSourceMode::GovernanceFileFallback,
            diagnostics,
        };
    };

    if !existing.iter().any(|p| p.intent_id == intent_id)
        && let Some(ref title_text) = title
    {
        let mut created = SourceEvent::new(
            format!("decapod-file-intent-{intent_id}"),
            "intent.created",
            &updated_at,
            SourceType::Decapod,
            &intent_id,
        )
        .with_transport("decapod/file-fallback")
        .with_payload(json!({ "title": title_text }));
        if let Some(ref tid) = todo_id {
            created = created.with_todo(tid);
        }
        events.push(created);
    }

    let modified_files: Vec<String> = doc
        .pointer("/sections/trajectory/modified_files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut ctx = SourceEvent::new(
        format!("decapod-file-ctx-{intent_id}-{updated_at}"),
        "context.resolved",
        &updated_at,
        SourceType::Decapod,
        &intent_id,
    )
    .with_transport("decapod/file-fallback")
    .with_payload(json!({
        "touched_files": modified_files,
        "summary": "Read-only governance.json fallback inspected (CLI unavailable)",
    }));
    if let Some(ref tid) = todo_id {
        ctx = ctx.with_todo(tid);
    }
    if let Some(ref rid) = run_id {
        ctx = ctx.with_run(rid);
    }
    events.push(ctx);

    DecapodEnrichmentReport {
        events,
        freshness: SourceFreshness::Fresh,
        source_mode: DecapodSourceMode::GovernanceFileFallback,
        diagnostics,
    }
}

fn resolve_target_intent_id(
    decapod_intent_id: Option<&str>,
    todo_id: Option<&str>,
    run_id: Option<&str>,
    existing: &[IntentProjection],
) -> Option<String> {
    if let Some(id) = decapod_intent_id
        && existing.iter().any(|p| p.intent_id == id)
    {
        return Some(id.to_string());
    }
    if let Some(tid) = todo_id
        && let Some(found) = existing
            .iter()
            .find(|p| p.custody.todo.as_ref().map(|t| t.id.as_str()) == Some(tid))
    {
        return Some(found.intent_id.clone());
    }
    if let Some(rid) = run_id
        && let Some(found) = existing
            .iter()
            .find(|p| p.custody.run_id.as_deref() == Some(rid))
    {
        return Some(found.intent_id.clone());
    }
    if existing.len() == 1 {
        return Some(existing[0].intent_id.clone());
    }
    decapod_intent_id.map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projection::{AuthorityState, EvidenceState, IntentStatus, Reducer};
    use tempfile::tempdir;

    #[test]
    fn rpc_enrichment_reconciles_decapod_validation_and_proof_onto_pincher_intent() {
        let pincher_events = vec![
            SourceEvent::new(
                "p1",
                "intent.created",
                "2026-12-05T10:00:00Z",
                SourceType::Pincher,
                "pincher-intent-1",
            )
            .with_todo("todo-abc")
            .with_payload(json!({"title": "Ship feature"})),
            SourceEvent::new(
                "p2",
                "run.ready",
                "2026-12-05T10:00:05Z",
                SourceType::Pincher,
                "pincher-intent-1",
            )
            .with_todo("todo-abc"),
        ];

        let mut reducer = Reducer::new();
        reducer.apply_batch(pincher_events);
        let before = reducer.state().projections();
        assert_eq!(before[0].status, IntentStatus::WaitingForEvidence);

        let observe_ws = json!({
            "success": true,
            "receipt": { "timestamp": "2026-12-05T10:01:00Z" },
            "result": {
                "evolution": {
                    "intent_lineage": {
                        "intent_id": "intent:change_xyz",
                        "refined_intent": "Ship feature"
                    },
                    "validation_receipt": {
                        "present": true,
                        "integrity_valid": true,
                        "forged_or_tampered": false,
                        "stale_vs_head": false,
                        "pass_count": 4,
                        "fail_count": 0,
                        "receipt_id": "val-receipt-1"
                    }
                },
                "snapshot": {
                    "worktree": {
                        "branch": "agent/ship",
                        "head_commit": "abc1234",
                        "path": ".decapod/workspaces/ship"
                    }
                }
            }
        });
        let observe_tl = json!({
            "success": true,
            "result": {
                "entries": [{ "task_id": "todo-abc", "intent_id": "intent:change_xyz" }]
            }
        });
        let state_resolve = json!({
            "success": true,
            "result": {
                "resolution": {
                    "proof": {
                        "proof_states": [{ "name": "cargo test", "status": "verified" }]
                    },
                    "blockers": []
                }
            }
        });

        let report = synthesize_from_rpc_outputs(
            Some(&observe_ws),
            Some(&observe_tl),
            Some(&state_resolve),
            &before,
            "2026-12-05T10:01:00Z",
        );
        assert_eq!(report.source_mode, DecapodSourceMode::CliRpc);
        assert_eq!(report.freshness, SourceFreshness::Fresh);

        reducer.apply_batch(report.events);
        let after = reducer
            .state()
            .projection("pincher-intent-1")
            .expect("reconciled projection");
        assert_eq!(after.custody.validation.state, EvidenceState::Passed);
        assert_eq!(after.custody.validation.source, Some(SourceType::Decapod));
        assert_eq!(after.custody.proof.state, EvidenceState::Passed);
        assert_eq!(after.custody.proof.source, Some(SourceType::Decapod));
        assert_eq!(after.authority, AuthorityState::Confirmed);
        assert_eq!(after.status, IntentStatus::ReadyForReview);
        assert!(after.has_authoritative_ready_evidence());
    }

    #[test]
    fn tampered_or_stale_decapod_receipt_never_claims_ready() {
        let observe_ws = json!({
            "success": true,
            "receipt": { "timestamp": "2026-12-05T10:01:00Z" },
            "result": {
                "evolution": {
                    "intent_lineage": { "intent_id": "intent:1", "refined_intent": "Test" },
                    "validation_receipt": {
                        "present": true,
                        "integrity_valid": false,
                        "forged_or_tampered": true,
                        "stale_vs_head": false,
                        "pass_count": 3,
                        "fail_count": 0
                    }
                }
            }
        });
        let report =
            synthesize_from_rpc_outputs(Some(&observe_ws), None, None, &[], "2026-12-05T10:01:00Z");
        let state = Reducer::new().reduce(report.events);
        let intent = state.projection("intent:1").expect("intent");
        assert_eq!(intent.custody.validation.state, EvidenceState::Failed);
        assert_eq!(intent.status, IntentStatus::Failed);
        assert!(!intent.has_authoritative_ready_evidence());
    }

    #[test]
    fn unavailable_cli_and_missing_decapod_dir_reports_unavailable() {
        let dir = tempdir().expect("tempdir");
        let adapter = DecapodEnrichmentAdapter::new(
            DecapodEnrichmentConfig::for_repo(dir.path())
                .with_decapod_bin(dir.path().join("nonexistent-decapod")),
        );
        let report = adapter.enrich(&[]);
        assert_eq!(report.source_mode, DecapodSourceMode::Unavailable);
        assert!(matches!(
            report.freshness,
            SourceFreshness::Unavailable { .. }
        ));
    }
}
