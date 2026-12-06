use crate::events::{
    RequestMode, SelectionContext, SelectionScope, SourceFreshness, SourceType,
    contains_sensitive_material, now_iso8601,
};
use crate::pincher_adapter::{
    InitRepoResponse, ModelCatalogResponse, PincherClient, PincherClientError,
    ProviderStatusSnapshot, ProviderUpdateRequest, sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;

const MAX_ACK_HISTORY: usize = 128;

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptState {
    Requested,
    Acknowledged,
    Rejected,
    TimedOut,
    Unavailable,
}

impl ReceiptState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Requested => "Requested",
            Self::Acknowledged => "Acknowledged",
            Self::Rejected => "Rejected",
            Self::TimedOut => "Timed out",
            Self::Unavailable => "Unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionAction {
    Approve,
    Deny,
    Respond,
}

impl DecisionAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
            Self::Respond => "respond",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReceipt {
    pub request_id: String,
    pub action_kind: String,
    pub intent_id: Option<String>,
    pub run_id: Option<String>,
    pub decision_id: Option<String>,
    pub state: ReceiptState,
    pub message: String,
    pub timestamp: String,
    /// Client-side routing receipts are never authoritative governance verdicts.
    /// Authoritative transitions arrive only via reconciled Pincher/Decapod events.
    pub authoritative: bool,
}

impl ActionReceipt {
    pub fn requested(
        action_kind: impl Into<String>,
        run_id: Option<String>,
        decision_id: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            request_id: next_request_id(),
            action_kind: action_kind.into(),
            intent_id: None,
            run_id,
            decision_id,
            state: ReceiptState::Requested,
            message: message.into(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }
}

pub fn next_request_id() -> String {
    let seq = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("req-{seq:06}")
}

/// Context-bound request routed through Pincher in either `ReadOnly` (explain /
/// investigate) or `GovernedChange` (fresh governed intent + admission) mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextualRequest {
    pub mode: RequestMode,
    pub prompt: String,
    #[serde(default)]
    pub selection: Option<SelectionContext>,
    #[serde(default)]
    pub scope_override: Option<SelectionScope>,
    #[serde(default)]
    pub require_fresh_intent: bool,
    #[serde(default)]
    pub custody_id: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

impl ContextualRequest {
    pub fn read_only(prompt: impl Into<String>, selection: Option<SelectionContext>) -> Self {
        Self {
            mode: RequestMode::ReadOnly,
            prompt: prompt.into(),
            selection,
            scope_override: None,
            require_fresh_intent: false,
            custody_id: None,
            actor: None,
        }
    }

    pub fn governed_change(prompt: impl Into<String>, selection: Option<SelectionContext>) -> Self {
        Self {
            mode: RequestMode::GovernedChange,
            prompt: prompt.into(),
            selection,
            scope_override: None,
            require_fresh_intent: true,
            custody_id: None,
            actor: None,
        }
    }

    pub fn with_scope_override(mut self, scope: SelectionScope) -> Self {
        self.scope_override = Some(scope);
        self
    }

    pub fn with_custody(mut self, custody_id: impl Into<String>) -> Self {
        self.custody_id = Some(custody_id.into());
        self
    }

    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = Some(actor.into());
        self
    }

    /// Returns the effective selection context with any user-edited scope applied.
    pub fn effective_selection(&self) -> Option<SelectionContext> {
        let mut selection = self.selection.clone()?;
        if let Some(scope) = &self.scope_override {
            selection.scope = scope.clone();
        }
        Some(selection)
    }

    /// Local fail-closed boundary validation prior to Pincher dispatch.
    pub fn validate(&self) -> Result<Option<SelectionContext>, String> {
        let trimmed = self.prompt.trim();
        if trimmed.is_empty() {
            return Err("Contextual request prompt cannot be empty".to_string());
        }
        if contains_sensitive_material(trimmed) {
            return Err(
                "Prompt contains sensitive/secret material and cannot be automatically dispatched"
                    .to_string(),
            );
        }
        if self.mode == RequestMode::ReadOnly && self.require_fresh_intent {
            return Err(
                "Read-only mode cannot acquire governed mutation intent; switch to GovernedChange"
                    .to_string(),
            );
        }
        if self.mode == RequestMode::GovernedChange && !self.require_fresh_intent {
            return Err(
                "GovernedChange requests must acquire fresh governed intent, custody, and admission"
                    .to_string(),
            );
        }
        if let Some(scope) = &self.scope_override {
            if scope.grants_authority {
                return Err("Scope override cannot grant authorization".to_string());
            }
            if scope.include_raw_source {
                return Err("Scope override cannot auto-transfer raw source".to_string());
            }
            if let Some(notes) = &scope.notes
                && contains_sensitive_material(notes)
            {
                return Err("Scope notes contain sensitive material".to_string());
            }
        }
        let effective = self.effective_selection();
        if let Some(ref ctx) = effective {
            ctx.validate_for_dispatch(self.mode)
                .map_err(|err| err.to_string())?;
        }
        Ok(effective)
    }
}

/// Locally enforces that `RequestMode::ReadOnly` can never dispatch mutating actions.
pub fn enforce_request_mode(mode: RequestMode, action_kind: &str) -> Result<(), String> {
    if mode == RequestMode::ReadOnly && is_mutating_action(action_kind) {
        return Err(format!(
            "Read-only mode blocks mutating action '{action_kind}'; explicitly switch to GovernedChange first"
        ));
    }
    Ok(())
}

pub fn is_mutating_action(action_kind: &str) -> bool {
    matches!(
        action_kind,
        "submit_intent"
            | "governed_change"
            | "decide.approve"
            | "decide.deny"
            | "decide.respond"
            | "approve"
            | "deny"
            | "cancel_run"
            | "cancel"
            | "resume_run"
            | "resume"
            | "send_message"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOperation {
    Approve,
    Deny,
    Cancel,
    Resume,
}

impl ActionOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
            Self::Cancel => "cancel",
            Self::Resume => "resume",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_lowercase().as_str() {
            "approve" | "decide.approve" => Some(Self::Approve),
            "deny" | "decide.deny" => Some(Self::Deny),
            "cancel" | "cancel_run" => Some(Self::Cancel),
            "resume" | "resume_run" => Some(Self::Resume),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionAckStatus {
    Accepted,
    Rejected,
    Revoked,
    Interrupted,
    Expired,
}

fn default_ack_source() -> SourceType {
    SourceType::Decapod
}

/// Canonical receipt-backed acknowledgement for approve/deny/cancel/resume actions.
///
/// Local decision/run state may only transition to acknowledged after verifying
/// an exact authorized canonical receipt bound to actor, repo, revision, operation,
/// scope, custody, request ID, and freshness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReceiptAck {
    pub receipt_id: String,
    pub receipt_sha256: String,
    pub actor: String,
    pub repo_id: String,
    pub subject_rev: String,
    pub operation: ActionOperation,
    pub scope: String,
    pub custody_id: String,
    pub request_id: String,
    pub freshness: SourceFreshness,
    pub status: ActionAckStatus,
    #[serde(default)]
    pub decision_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub issued_at: String,
    #[serde(default = "default_ack_source")]
    pub authoritative_source: SourceType,
}

impl ActionReceiptAck {
    /// Computes the deterministic canonical SHA-256 digest over the bound receipt fields.
    pub fn canonical_sha256(&self) -> String {
        let status_str = match self.status {
            ActionAckStatus::Accepted => "accepted",
            ActionAckStatus::Rejected => "rejected",
            ActionAckStatus::Revoked => "revoked",
            ActionAckStatus::Interrupted => "interrupted",
            ActionAckStatus::Expired => "expired",
        };
        let canonical = format!(
            "v1|receipt_id={}|actor={}|repo_id={}|subject_rev={}|operation={}|scope={}|custody_id={}|request_id={}|status={status_str}",
            self.receipt_id,
            self.actor,
            self.repo_id,
            self.subject_rev,
            self.operation.as_str(),
            self.scope,
            self.custody_id,
            self.request_id,
        );
        sha256_hex(canonical.as_bytes())
    }

    /// Populates `receipt_sha256` with the canonical SHA-256 digest of this receipt.
    pub fn with_computed_sha256(mut self) -> Self {
        self.receipt_sha256 = self.canonical_sha256();
        self
    }

    pub fn is_valid_sha256_hex(value: &str) -> bool {
        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingAckLifecycle {
    Pending,
    Acknowledged { receipt_id: String },
    Rejected { reason: String },
    Revoked { receipt_id: String, reason: String },
    Interrupted { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingActionRequest {
    pub request_id: String,
    pub actor: String,
    pub repo_id: String,
    pub subject_rev: String,
    pub operation: ActionOperation,
    pub scope: String,
    pub custody_id: String,
    pub intent_id: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub decision_id: Option<String>,
    pub requested_at: String,
    pub state: PendingAckLifecycle,
}

#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptAckRejection {
    #[error("receipt source {0:?} is not authorized canonical Decapod authority")]
    UnauthorizedSource(SourceType),
    #[error("receipt missing or invalid field: {0}")]
    InvalidReceiptFormat(String),
    #[error("receipt canonical sha256 digest mismatch")]
    DigestMismatch,
    #[error("receipt is stale or unavailable: {0}")]
    StaleOrUnavailableReceipt(String),
    #[error("late or unknown request_id: {0}")]
    LateOrUnknownRequest(String),
    #[error("duplicate receipt already processed: {receipt_id}")]
    DuplicateReceipt { receipt_id: String },
    #[error("replayed receipt detected: {receipt_id}")]
    ReplayDetected { receipt_id: String },
    #[error("cross-repo receipt mismatch: expected {expected}, got {actual}")]
    CrossRepoMismatch { expected: String, actual: String },
    #[error("subject revision mismatch: expected {expected}, got {actual}")]
    SubjectRevisionMismatch { expected: String, actual: String },
    #[error("actor mismatch: expected {expected}, got {actual}")]
    ActorMismatch { expected: String, actual: String },
    #[error("operation mismatch: expected {expected:?}, got {actual:?}")]
    OperationMismatch {
        expected: ActionOperation,
        actual: ActionOperation,
    },
    #[error("scope mismatch: expected {expected}, got {actual}")]
    ScopeMismatch { expected: String, actual: String },
    #[error("custody mismatch: expected {expected}, got {actual}")]
    CustodyMismatch { expected: String, actual: String },
    #[error("request already in terminal state: {state}")]
    RequestAlreadyTerminal { state: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptAckOutcome {
    Acknowledged {
        request_id: String,
        receipt_id: String,
        operation: ActionOperation,
    },
    DeniedByAuthority {
        request_id: String,
        receipt_id: String,
        reason: String,
    },
    Revoked {
        request_id: String,
        receipt_id: String,
        operation: ActionOperation,
    },
    Interrupted {
        request_id: String,
        receipt_id: String,
        operation: ActionOperation,
    },
    Rejected(ReceiptAckRejection),
}

/// Bounded ledger verifying canonical `ActionReceiptAck` bindings before any
/// local decision/run acknowledgement transition occurs.
#[derive(Debug, Default, Clone)]
pub struct ReceiptAckLedger {
    pending: BTreeMap<String, PendingActionRequest>,
    consumed_receipt_ids: HashMap<String, String>,
    consumed_digests: HashMap<String, String>,
    history: Vec<ActionReceiptAck>,
}

impl ReceiptAckLedger {
    pub fn register(&mut self, request: PendingActionRequest) {
        self.pending.insert(request.request_id.clone(), request);
    }

    pub fn get(&self, request_id: &str) -> Option<&PendingActionRequest> {
        self.pending.get(request_id)
    }

    pub fn pending_requests(&self) -> Vec<&PendingActionRequest> {
        self.pending.values().collect()
    }

    pub fn history(&self) -> &[ActionReceiptAck] {
        &self.history
    }

    /// Marks any pending requests for an interrupted run as `Interrupted` so
    /// late receipts cannot silently acknowledge interrupted actions.
    pub fn mark_run_interrupted(&mut self, run_id: &str, reason: &str) -> Vec<String> {
        let mut interrupted = Vec::new();
        for req in self.pending.values_mut() {
            if req.run_id.as_deref() == Some(run_id)
                && matches!(req.state, PendingAckLifecycle::Pending)
            {
                req.state = PendingAckLifecycle::Interrupted {
                    reason: reason.to_string(),
                };
                interrupted.push(req.request_id.clone());
            }
        }
        interrupted
    }

    pub fn verify_and_apply(&mut self, ack: ActionReceiptAck) -> ReceiptAckOutcome {
        if ack.authoritative_source != SourceType::Decapod {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::UnauthorizedSource(
                ack.authoritative_source,
            ));
        }
        if ack.receipt_id.trim().is_empty() {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                "receipt_id".to_string(),
            ));
        }
        if !ActionReceiptAck::is_valid_sha256_hex(&ack.receipt_sha256) {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                "receipt_sha256".to_string(),
            ));
        }
        if ack.actor.trim().is_empty() {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                "actor".to_string(),
            ));
        }
        if ack.repo_id.trim().is_empty() {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                "repo_id".to_string(),
            ));
        }
        if ack.subject_rev.trim().is_empty() {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                "subject_rev".to_string(),
            ));
        }
        if ack.scope.trim().is_empty() {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                "scope".to_string(),
            ));
        }
        if ack.custody_id.trim().is_empty() {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                "custody_id".to_string(),
            ));
        }
        if ack.request_id.trim().is_empty() {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                "request_id".to_string(),
            ));
        }

        // Verify canonical digest integrity.
        let expected_digest = ack.canonical_sha256();
        if !ack.receipt_sha256.eq_ignore_ascii_case(&expected_digest) {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::DigestMismatch);
        }

        // Check replay and duplicate receipts before looking up state.
        if let Some(existing_req) = self.consumed_receipt_ids.get(&ack.receipt_id) {
            if existing_req == &ack.request_id {
                return ReceiptAckOutcome::Rejected(ReceiptAckRejection::DuplicateReceipt {
                    receipt_id: ack.receipt_id,
                });
            }
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::ReplayDetected {
                receipt_id: ack.receipt_id,
            });
        }
        let digest_key = ack.receipt_sha256.to_lowercase();
        if let Some(existing_req) = self.consumed_digests.get(&digest_key) {
            if existing_req == &ack.request_id {
                return ReceiptAckOutcome::Rejected(ReceiptAckRejection::DuplicateReceipt {
                    receipt_id: ack.receipt_id,
                });
            }
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::ReplayDetected {
                receipt_id: ack.receipt_id,
            });
        }

        // Require fresh canonical receipt (revocation is always honored even if prior ack aged).
        if ack.status != ActionAckStatus::Revoked && ack.freshness != SourceFreshness::Fresh {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::StaleOrUnavailableReceipt(
                ack.freshness.label(),
            ));
        }

        let Some(pending) = self.pending.get_mut(&ack.request_id) else {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::LateOrUnknownRequest(
                ack.request_id,
            ));
        };

        // Strict cross-repo and binding validation.
        if pending.repo_id != ack.repo_id {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::CrossRepoMismatch {
                expected: pending.repo_id.clone(),
                actual: ack.repo_id,
            });
        }
        if pending.subject_rev != ack.subject_rev {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::SubjectRevisionMismatch {
                expected: pending.subject_rev.clone(),
                actual: ack.subject_rev,
            });
        }
        if pending.actor != ack.actor {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::ActorMismatch {
                expected: pending.actor.clone(),
                actual: ack.actor,
            });
        }
        if pending.operation != ack.operation {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::OperationMismatch {
                expected: pending.operation,
                actual: ack.operation,
            });
        }
        if pending.scope != ack.scope {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::ScopeMismatch {
                expected: pending.scope.clone(),
                actual: ack.scope,
            });
        }
        if pending.custody_id != ack.custody_id {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::CustodyMismatch {
                expected: pending.custody_id.clone(),
                actual: ack.custody_id,
            });
        }

        // Handle revocation even on previously acknowledged requests.
        if ack.status == ActionAckStatus::Revoked {
            let reason = format!("revoked by canonical receipt {}", ack.receipt_id);
            pending.state = PendingAckLifecycle::Revoked {
                receipt_id: ack.receipt_id.clone(),
                reason,
            };
            self.record_consumed(ack.clone(), digest_key);
            return ReceiptAckOutcome::Revoked {
                request_id: ack.request_id,
                receipt_id: ack.receipt_id,
                operation: ack.operation,
            };
        }

        // Reject late receipts for requests that already reached a terminal state.
        if !matches!(pending.state, PendingAckLifecycle::Pending) {
            let state_desc = match &pending.state {
                PendingAckLifecycle::Acknowledged { receipt_id } => {
                    format!("already_acknowledged ({receipt_id})")
                }
                PendingAckLifecycle::Rejected { reason } => format!("already_rejected ({reason})"),
                PendingAckLifecycle::Revoked { receipt_id, .. } => {
                    format!("revoked ({receipt_id})")
                }
                PendingAckLifecycle::Interrupted { reason } => format!("interrupted ({reason})"),
                PendingAckLifecycle::Pending => unreachable!(),
            };
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::RequestAlreadyTerminal {
                state: state_desc,
            });
        }

        let outcome = match ack.status {
            ActionAckStatus::Accepted => {
                pending.state = PendingAckLifecycle::Acknowledged {
                    receipt_id: ack.receipt_id.clone(),
                };
                ReceiptAckOutcome::Acknowledged {
                    request_id: ack.request_id.clone(),
                    receipt_id: ack.receipt_id.clone(),
                    operation: ack.operation,
                }
            }
            ActionAckStatus::Rejected | ActionAckStatus::Expired => {
                let reason = if ack.status == ActionAckStatus::Expired {
                    "canonical receipt expired".to_string()
                } else {
                    "canonical authority rejected action".to_string()
                };
                pending.state = PendingAckLifecycle::Rejected {
                    reason: reason.clone(),
                };
                ReceiptAckOutcome::DeniedByAuthority {
                    request_id: ack.request_id.clone(),
                    receipt_id: ack.receipt_id.clone(),
                    reason,
                }
            }
            ActionAckStatus::Interrupted => {
                pending.state = PendingAckLifecycle::Interrupted {
                    reason: format!("interrupted (receipt {})", ack.receipt_id),
                };
                ReceiptAckOutcome::Interrupted {
                    request_id: ack.request_id.clone(),
                    receipt_id: ack.receipt_id.clone(),
                    operation: ack.operation,
                }
            }
            ActionAckStatus::Revoked => unreachable!(),
        };

        self.record_consumed(ack, digest_key);
        outcome
    }

    fn record_consumed(&mut self, ack: ActionReceiptAck, digest_key: String) {
        self.consumed_receipt_ids
            .insert(ack.receipt_id.clone(), ack.request_id.clone());
        self.consumed_digests
            .insert(digest_key, ack.request_id.clone());
        self.history.push(ack);
        if self.history.len() > MAX_ACK_HISTORY {
            let excess = self.history.len() - MAX_ACK_HISTORY;
            self.history.drain(0..excess);
        }
    }
}

/// Receipt-backed human action router.
///
/// Implementations forward human intent/decisions to Pincher (via CLI or HTTP API)
/// and return an explicit `ActionReceipt`. Callers must NEVER optimistically mutate
/// authoritative governance projections based on a receipt alone.
pub trait ActionRouter {
    fn submit_intent(&self, repo: &Path, prompt: &str) -> ActionReceipt;
    fn decide(
        &self,
        repo: &Path,
        run_id: &str,
        decision_id: &str,
        action: DecisionAction,
        comment: Option<&str>,
    ) -> ActionReceipt;
    fn send_message(&self, repo: &Path, run_id: &str, message: &str) -> ActionReceipt;
    fn cancel_run(&self, repo: &Path, run_id: &str) -> ActionReceipt;
    fn resume_run(&self, repo: &Path, run_id: &str, message: Option<&str>) -> ActionReceipt;
    fn submit_contextual_request(&self, repo: &Path, request: &ContextualRequest) -> ActionReceipt {
        if let Err(err) = request.validate() {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: format!("contextual.{}", request.mode.as_str()),
                intent_id: None,
                run_id: None,
                decision_id: None,
                state: ReceiptState::Rejected,
                message: err,
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        match request.mode {
            RequestMode::ReadOnly => ActionReceipt {
                request_id: next_request_id(),
                action_kind: "contextual.read_only".to_string(),
                intent_id: None,
                run_id: None,
                decision_id: None,
                state: ReceiptState::Unavailable,
                message: "read-only contextual explain transport not supported by this router"
                    .to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            },
            RequestMode::GovernedChange => self.submit_intent(repo, &request.prompt),
        }
    }
}

/// Mode-enforcing wrapper around any `ActionRouter` that locally blocks mutating
/// actions whenever `RequestMode::ReadOnly` is active.
pub struct GuardedActionRouter<'a> {
    inner: &'a dyn ActionRouter,
    mode: RequestMode,
}

impl<'a> GuardedActionRouter<'a> {
    pub fn new(inner: &'a dyn ActionRouter, mode: RequestMode) -> Self {
        Self { inner, mode }
    }

    fn rejected_read_only(
        &self,
        action_kind: &str,
        run_id: Option<&str>,
        decision_id: Option<&str>,
        reason: String,
    ) -> ActionReceipt {
        ActionReceipt {
            request_id: next_request_id(),
            action_kind: action_kind.to_string(),
            intent_id: None,
            run_id: run_id.map(str::to_owned),
            decision_id: decision_id.map(str::to_owned),
            state: ReceiptState::Rejected,
            message: reason,
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }
}

impl ActionRouter for GuardedActionRouter<'_> {
    fn submit_intent(&self, repo: &Path, prompt: &str) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "submit_intent") {
            return self.rejected_read_only("submit_intent", None, None, reason);
        }
        self.inner.submit_intent(repo, prompt)
    }

    fn decide(
        &self,
        repo: &Path,
        run_id: &str,
        decision_id: &str,
        action: DecisionAction,
        comment: Option<&str>,
    ) -> ActionReceipt {
        let kind = format!("decide.{}", action.as_str());
        if let Err(reason) = enforce_request_mode(self.mode, &kind) {
            return self.rejected_read_only(&kind, Some(run_id), Some(decision_id), reason);
        }
        self.inner
            .decide(repo, run_id, decision_id, action, comment)
    }

    fn send_message(&self, repo: &Path, run_id: &str, message: &str) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "send_message") {
            return self.rejected_read_only("send_message", Some(run_id), None, reason);
        }
        self.inner.send_message(repo, run_id, message)
    }

    fn cancel_run(&self, repo: &Path, run_id: &str) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "cancel_run") {
            return self.rejected_read_only("cancel_run", Some(run_id), None, reason);
        }
        self.inner.cancel_run(repo, run_id)
    }

    fn resume_run(&self, repo: &Path, run_id: &str, message: Option<&str>) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "resume_run") {
            return self.rejected_read_only("resume_run", Some(run_id), None, reason);
        }
        self.inner.resume_run(repo, run_id, message)
    }

    fn submit_contextual_request(&self, repo: &Path, request: &ContextualRequest) -> ActionReceipt {
        if self.mode == RequestMode::ReadOnly && request.mode == RequestMode::GovernedChange {
            return self.rejected_read_only(
                "governed_change",
                None,
                None,
                "Read-only mode blocks GovernedChange dispatch; explicitly switch mode first"
                    .to_string(),
            );
        }
        self.inner.submit_contextual_request(repo, request)
    }
}

/// Read-only action router used in `--fixture` mode or when no Pincher transport exists.
#[derive(Debug, Default, Clone)]
pub struct ReadOnlyActionRouter {
    pub reason: String,
}

impl ReadOnlyActionRouter {
    pub fn fixture() -> Self {
        Self {
            reason: "fixture/read-only mode: no live Pincher action transport configured"
                .to_string(),
        }
    }

    fn unavailable(
        &self,
        action_kind: &str,
        run_id: Option<&str>,
        decision_id: Option<&str>,
    ) -> ActionReceipt {
        ActionReceipt {
            request_id: next_request_id(),
            action_kind: action_kind.to_string(),
            intent_id: None,
            run_id: run_id.map(str::to_owned),
            decision_id: decision_id.map(str::to_owned),
            state: ReceiptState::Unavailable,
            message: self.reason.clone(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }
}

impl ActionRouter for ReadOnlyActionRouter {
    fn submit_intent(&self, _repo: &Path, _prompt: &str) -> ActionReceipt {
        self.unavailable("submit_intent", None, None)
    }

    fn decide(
        &self,
        _repo: &Path,
        run_id: &str,
        decision_id: &str,
        action: DecisionAction,
        _comment: Option<&str>,
    ) -> ActionReceipt {
        self.unavailable(
            &format!("decide.{}", action.as_str()),
            Some(run_id),
            Some(decision_id),
        )
    }

    fn send_message(&self, _repo: &Path, run_id: &str, _message: &str) -> ActionReceipt {
        self.unavailable("send_message", Some(run_id), None)
    }

    fn cancel_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
        self.unavailable("cancel_run", Some(run_id), None)
    }

    fn resume_run(&self, _repo: &Path, run_id: &str, _message: Option<&str>) -> ActionReceipt {
        self.unavailable("resume_run", Some(run_id), None)
    }

    fn submit_contextual_request(
        &self,
        _repo: &Path,
        request: &ContextualRequest,
    ) -> ActionReceipt {
        if let Err(err) = request.validate() {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: format!("contextual.{}", request.mode.as_str()),
                intent_id: None,
                run_id: None,
                decision_id: None,
                state: ReceiptState::Rejected,
                message: err,
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        self.unavailable(&format!("contextual.{}", request.mode.as_str()), None, None)
    }
}

#[derive(Debug, Clone)]
pub struct PincherActionRouter {
    pub pincher_bin: Option<PathBuf>,
    pub pincher_url: Option<String>,
    pub auth_token: Option<String>,
    pub http_timeout_ms: u64,
}

/// Alias for `PincherActionRouter` used by host-contract callers.
pub type ActionExecutor = PincherActionRouter;

impl PincherActionRouter {
    pub fn new(
        pincher_bin: Option<PathBuf>,
        pincher_url: Option<String>,
        auth_token: Option<String>,
    ) -> Self {
        Self {
            pincher_bin,
            pincher_url,
            auth_token: auth_token.or_else(|| std::env::var("PINCHER_AUTH_TOKEN").ok()),
            http_timeout_ms: 4_000,
        }
    }

    pub fn client(&self) -> Result<PincherClient, PincherClientError> {
        let url = self
            .pincher_url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .ok_or(PincherClientError::NotConfigured)?;
        Ok(PincherClient::new(url, self.auth_token.clone()).with_timeout_ms(self.http_timeout_ms))
    }

    /// Pass-through query for Pincher's live model catalog (`GET /v1/models`).
    pub fn fetch_models(&self) -> Result<ModelCatalogResponse, PincherClientError> {
        self.client()?.fetch_models()
    }

    /// Pass-through update for provider/model/reasoning_effort (`POST /v1/provider`).
    pub fn update_provider(
        &self,
        update: &ProviderUpdateRequest,
    ) -> Result<ProviderStatusSnapshot, PincherClientError> {
        self.client()?.update_provider(update)
    }

    /// Explicit bounded repository initialization (`POST /v1/init-repo`).
    pub fn init_repo(
        &self,
        path: &Path,
        create_git_if_missing: bool,
    ) -> Result<InitRepoResponse, PincherClientError> {
        self.client()?.init_repo(path, create_git_if_missing)
    }

    fn post_http(
        &self,
        endpoint: &str,
        body: Value,
        action_kind: &str,
        run_id: Option<&str>,
        decision_id: Option<&str>,
    ) -> ActionReceipt {
        let request_id = next_request_id();
        let Some(base_url) = self.pincher_url.as_deref() else {
            return ActionReceipt {
                request_id,
                action_kind: action_kind.to_string(),
                intent_id: None,
                run_id: run_id.map(str::to_owned),
                decision_id: decision_id.map(str::to_owned),
                state: ReceiptState::Unavailable,
                message: "pincher_url not configured".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        };

        let url = format!("{}{}", base_url.trim_end_matches('/'), endpoint);
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_millis(self.http_timeout_ms)))
            .http_status_as_error(false)
            .build()
            .new_agent();

        let mut req = agent.post(&url).header("X-Amnion-Request-Id", &request_id);
        if let Some(token) = self.auth_token.as_deref()
            && !token.is_empty()
        {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }

        match req.send_json(&body) {
            Ok(mut response) => {
                let status = response.status().as_u16();
                let text = response.body_mut().read_to_string().unwrap_or_default();
                let parsed = serde_json::from_str::<Value>(&text).ok();
                let remote_req_id = parsed
                    .as_ref()
                    .and_then(|v| v.get("request_id").and_then(Value::as_str))
                    .map(str::to_owned)
                    .unwrap_or(request_id);
                let intent_id = parsed
                    .as_ref()
                    .and_then(|v| v.get("intent_id").and_then(Value::as_str))
                    .map(str::to_owned);
                let remote_run_id = parsed
                    .as_ref()
                    .and_then(|v| v.get("run_id").and_then(Value::as_str))
                    .map(str::to_owned)
                    .or_else(|| run_id.map(str::to_owned));
                let msg = parsed
                    .as_ref()
                    .and_then(|v| {
                        v.get("message")
                            .or_else(|| v.get("error"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        if text.trim().is_empty() {
                            format!("HTTP {status}")
                        } else {
                            text.trim().to_string()
                        }
                    });

                let state = match status {
                    200..=201 | 204 => ReceiptState::Acknowledged,
                    202 => ReceiptState::Requested,
                    408 | 504 => ReceiptState::TimedOut,
                    400..=599 => ReceiptState::Rejected,
                    _ => ReceiptState::Unavailable,
                };

                ActionReceipt {
                    request_id: remote_req_id,
                    action_kind: action_kind.to_string(),
                    intent_id,
                    run_id: remote_run_id,
                    decision_id: decision_id.map(str::to_owned),
                    state,
                    message: msg,
                    timestamp: now_iso8601(),
                    authoritative: false,
                }
            }
            Err(err) => {
                let err_str = err.to_string();
                let state = if err_str.to_lowercase().contains("timeout")
                    || err_str.to_lowercase().contains("timed out")
                {
                    ReceiptState::TimedOut
                } else {
                    ReceiptState::Unavailable
                };
                ActionReceipt {
                    request_id,
                    action_kind: action_kind.to_string(),
                    intent_id: None,
                    run_id: run_id.map(str::to_owned),
                    decision_id: decision_id.map(str::to_owned),
                    state,
                    message: format!("Pincher HTTP transport error: {err_str}"),
                    timestamp: now_iso8601(),
                    authoritative: false,
                }
            }
        }
    }

    fn run_cli(
        &self,
        args: &[String],
        action_kind: &str,
        run_id: Option<&str>,
        decision_id: Option<&str>,
    ) -> ActionReceipt {
        let request_id = next_request_id();
        let bin = self
            .pincher_bin
            .clone()
            .unwrap_or_else(|| PathBuf::from("pincher"));

        match Command::new(&bin).args(args).output() {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let parsed = serde_json::from_str::<Value>(&stdout).ok();
                let remote_req_id = parsed
                    .as_ref()
                    .and_then(|v| v.get("request_id").and_then(Value::as_str))
                    .map(str::to_owned)
                    .unwrap_or(request_id);
                let intent_id = parsed
                    .as_ref()
                    .and_then(|v| v.get("intent_id").and_then(Value::as_str))
                    .map(str::to_owned);
                let remote_run_id = parsed
                    .as_ref()
                    .and_then(|v| v.get("run_id").and_then(Value::as_str))
                    .map(str::to_owned)
                    .or_else(|| run_id.map(str::to_owned));

                if output.status.success() {
                    let msg = parsed
                        .as_ref()
                        .and_then(|v| v.get("message").and_then(Value::as_str))
                        .map(str::to_owned)
                        .unwrap_or_else(|| {
                            if stdout.is_empty() {
                                "Pincher CLI acknowledged request".to_string()
                            } else {
                                stdout
                            }
                        });
                    ActionReceipt {
                        request_id: remote_req_id,
                        action_kind: action_kind.to_string(),
                        intent_id,
                        run_id: remote_run_id,
                        decision_id: decision_id.map(str::to_owned),
                        state: ReceiptState::Acknowledged,
                        message: msg,
                        timestamp: now_iso8601(),
                        authoritative: false,
                    }
                } else {
                    let msg = if !stderr.is_empty() {
                        stderr
                    } else if !stdout.is_empty() {
                        stdout
                    } else {
                        format!("Pincher CLI exited {:?}", output.status.code())
                    };
                    ActionReceipt {
                        request_id: remote_req_id,
                        action_kind: action_kind.to_string(),
                        intent_id,
                        run_id: remote_run_id,
                        decision_id: decision_id.map(str::to_owned),
                        state: ReceiptState::Rejected,
                        message: msg,
                        timestamp: now_iso8601(),
                        authoritative: false,
                    }
                }
            }
            Err(err) => ActionReceipt {
                request_id,
                action_kind: action_kind.to_string(),
                intent_id: None,
                run_id: run_id.map(str::to_owned),
                decision_id: decision_id.map(str::to_owned),
                state: ReceiptState::Unavailable,
                message: format!("Pincher CLI unavailable ({}): {err}", bin.display()),
                timestamp: now_iso8601(),
                authoritative: false,
            },
        }
    }
}

impl ActionRouter for PincherActionRouter {
    fn submit_intent(&self, repo: &Path, prompt: &str) -> ActionReceipt {
        let trimmed = prompt.trim();
        if trimmed.is_empty() {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: "submit_intent".to_string(),
                intent_id: None,
                run_id: None,
                decision_id: None,
                state: ReceiptState::Rejected,
                message: "Intent prompt cannot be empty".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        if self.pincher_url.is_some() {
            return self.post_http(
                "/v1/intents",
                json!({
                    "repo": repo.to_string_lossy(),
                    "prompt": trimmed,
                }),
                "submit_intent",
                None,
                None,
            );
        }
        let args = vec![
            "run".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--prompt".to_string(),
            trimmed.to_string(),
            "--json".to_string(),
        ];
        self.run_cli(&args, "submit_intent", None, None)
    }

    fn decide(
        &self,
        repo: &Path,
        run_id: &str,
        decision_id: &str,
        action: DecisionAction,
        comment: Option<&str>,
    ) -> ActionReceipt {
        let action_kind = format!("decide.{}", action.as_str());
        if self.pincher_url.is_some() {
            let mut body = json!({
                "repo": repo.to_string_lossy(),
                "action": action.as_str(),
            });
            if let Some(c) = comment.filter(|s| !s.trim().is_empty()) {
                body["comment"] = json!(c.trim());
            }
            return self.post_http(
                &format!("/v1/runs/{run_id}/decisions/{decision_id}"),
                body,
                &action_kind,
                Some(run_id),
                Some(decision_id),
            );
        }
        let mut args = vec![
            "decide".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--run-id".to_string(),
            run_id.to_string(),
            "--decision-id".to_string(),
            decision_id.to_string(),
            "--action".to_string(),
            action.as_str().to_string(),
        ];
        if let Some(c) = comment.filter(|s| !s.trim().is_empty()) {
            args.push("--comment".to_string());
            args.push(c.trim().to_string());
        }
        args.push("--json".to_string());
        self.run_cli(&args, &action_kind, Some(run_id), Some(decision_id))
    }

    fn send_message(&self, repo: &Path, run_id: &str, message: &str) -> ActionReceipt {
        let trimmed = message.trim();
        if trimmed.is_empty() {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: "send_message".to_string(),
                intent_id: None,
                run_id: Some(run_id.to_string()),
                decision_id: None,
                state: ReceiptState::Rejected,
                message: "Message cannot be empty".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        if self.pincher_url.is_some() {
            return self.post_http(
                &format!("/v1/runs/{run_id}/messages"),
                json!({
                    "repo": repo.to_string_lossy(),
                    "message": trimmed,
                }),
                "send_message",
                Some(run_id),
                None,
            );
        }
        let args = vec![
            "message".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--run-id".to_string(),
            run_id.to_string(),
            "--message".to_string(),
            trimmed.to_string(),
            "--json".to_string(),
        ];
        self.run_cli(&args, "send_message", Some(run_id), None)
    }

    fn cancel_run(&self, repo: &Path, run_id: &str) -> ActionReceipt {
        if self.pincher_url.is_some() {
            return self.post_http(
                &format!("/v1/runs/{run_id}/cancel"),
                json!({ "repo": repo.to_string_lossy() }),
                "cancel_run",
                Some(run_id),
                None,
            );
        }
        let args = vec![
            "cancel".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--run-id".to_string(),
            run_id.to_string(),
            "--json".to_string(),
        ];
        self.run_cli(&args, "cancel_run", Some(run_id), None)
    }

    fn resume_run(&self, repo: &Path, run_id: &str, message: Option<&str>) -> ActionReceipt {
        if self.pincher_url.is_some() {
            let mut body = json!({ "repo": repo.to_string_lossy() });
            if let Some(m) = message.filter(|s| !s.trim().is_empty()) {
                body["message"] = json!(m.trim());
            }
            return self.post_http(
                &format!("/v1/runs/{run_id}/resume"),
                body,
                "resume_run",
                Some(run_id),
                None,
            );
        }
        let mut args = vec![
            "resume".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--run-id".to_string(),
            run_id.to_string(),
        ];
        if let Some(m) = message.filter(|s| !s.trim().is_empty()) {
            args.push("--message".to_string());
            args.push(m.trim().to_string());
        }
        args.push("--json".to_string());
        self.run_cli(&args, "resume_run", Some(run_id), None)
    }

    fn submit_contextual_request(&self, repo: &Path, request: &ContextualRequest) -> ActionReceipt {
        let action_kind = format!("contextual.{}", request.mode.as_str());
        let effective_selection = match request.validate() {
            Ok(sel) => sel,
            Err(err) => {
                return ActionReceipt {
                    request_id: next_request_id(),
                    action_kind,
                    intent_id: None,
                    run_id: None,
                    decision_id: None,
                    state: ReceiptState::Rejected,
                    message: err,
                    timestamp: now_iso8601(),
                    authoritative: false,
                };
            }
        };

        let trimmed = request.prompt.trim();
        if self.pincher_url.is_some() {
            let endpoint = match request.mode {
                RequestMode::ReadOnly => "/v1/explain",
                RequestMode::GovernedChange => "/v1/intents",
            };
            let mut body = json!({
                "repo": repo.to_string_lossy(),
                "mode": request.mode.as_str(),
                "prompt": trimmed,
                "require_fresh_intent": request.require_fresh_intent,
                "grants_authority": false,
                "include_raw_source": false,
            });
            if let Some(sel) = &effective_selection {
                body["selection_context"] = serde_json::to_value(sel).unwrap_or(Value::Null);
            }
            if let Some(custody_id) = &request.custody_id {
                body["custody_id"] = json!(custody_id);
            }
            if let Some(actor) = &request.actor {
                body["actor"] = json!(actor);
            }
            return self.post_http(endpoint, body, &action_kind, None, None);
        }

        let subcommand = match request.mode {
            RequestMode::ReadOnly => "explain",
            RequestMode::GovernedChange => "run",
        };
        let mut args = vec![
            subcommand.to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--mode".to_string(),
            request.mode.as_str().to_string(),
            "--prompt".to_string(),
            trimmed.to_string(),
        ];
        if let Some(sel) = &effective_selection
            && let Ok(serialized) = serde_json::to_string(sel)
        {
            args.push("--selection-context".to_string());
            args.push(serialized);
        }
        args.push("--json".to_string());
        self.run_cli(&args, &action_kind, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn read_only_router_returns_explicit_unavailable_receipt() {
        let router = ReadOnlyActionRouter::fixture();
        let receipt = router.decide(
            Path::new("."),
            "run-1",
            "dec-1",
            DecisionAction::Approve,
            None,
        );
        assert_eq!(receipt.state, ReceiptState::Unavailable);
        assert!(!receipt.authoritative);
    }

    #[test]
    fn missing_pincher_bin_returns_unavailable_never_acknowledged() {
        let router = PincherActionRouter::new(
            Some(PathBuf::from("/nonexistent/pincher-bin-xyz")),
            None,
            None,
        );
        let receipt = router.submit_intent(Path::new("."), "Ship v0.2.0");
        assert_eq!(receipt.state, ReceiptState::Unavailable);
        assert!(!receipt.authoritative);
    }

    #[test]
    fn empty_intent_prompt_is_rejected_without_invoking_transport() {
        let router = PincherActionRouter::new(
            Some(PathBuf::from("/nonexistent/pincher-bin-xyz")),
            None,
            None,
        );
        let receipt = router.submit_intent(Path::new("."), "   ");
        assert_eq!(receipt.state, ReceiptState::Rejected);
        assert!(!receipt.authoritative);
    }
}
