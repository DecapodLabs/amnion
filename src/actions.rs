use crate::events::{
    ComparisonContext, RequestMode, SelectionContext, SelectionScope, SourceFreshness, SourceType,
    contains_sensitive_material, normalize_timestamp, now_iso8601, parse_iso8601_unix_seconds,
};
use crate::orchestration::OrchestrationEnvelope;
use crate::pincher_adapter::{
    DEFAULT_HTTP_CONNECT_TIMEOUT_MS, DEFAULT_HTTP_READ_TIMEOUT_MS, InitRepoResponse,
    ModelCatalogResponse, PincherClient, PincherClientError, ProviderStatusSnapshot,
    ProviderUpdateRequest, sha256_hex, validate_loopback_url,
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
pub const DEFAULT_ACTION_TIMEOUT_MS: u64 = 30_000;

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

/// End-to-end correlation envelope carried across optional human control dispatch,
/// transport receipts, pending ledger entries, and canonical acknowledgements.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCorrelation {
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub work_unit_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub subject_rev: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub custody_id: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReceipt {
    pub request_id: String,
    pub action_kind: String,
    pub intent_id: Option<String>,
    pub run_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub work_unit_id: Option<String>,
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
            session_id: None,
            work_unit_id: None,
            decision_id,
            state: ReceiptState::Requested,
            message: message.into(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }

    /// Fills any unset correlation identifiers from `correlation` while keeping
    /// non-empty remote values intact.
    pub fn with_correlation(mut self, correlation: &ActionCorrelation) -> Self {
        if self.intent_id.is_none() {
            self.intent_id = correlation.intent_id.clone();
        }
        if self.run_id.is_none() {
            self.run_id = correlation.run_id.clone();
        }
        if self.session_id.is_none() {
            self.session_id = correlation.session_id.clone();
        }
        if self.work_unit_id.is_none() {
            self.work_unit_id = correlation.work_unit_id.clone();
        }
        self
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<ComparisonContext>,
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
            comparison: None,
            scope_override: None,
            require_fresh_intent: false,
            custody_id: None,
            actor: None,
        }
    }

    pub fn read_only_comparison(prompt: impl Into<String>, comparison: ComparisonContext) -> Self {
        Self {
            mode: RequestMode::ReadOnly,
            prompt: prompt.into(),
            selection: None,
            comparison: Some(comparison),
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
            comparison: None,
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
        if let Some(ref cmp) = self.comparison {
            if self.mode != RequestMode::ReadOnly {
                return Err(
                    "Comparison inquiries are strictly read-only; start a separate GovernedChange request for mutations"
                        .to_string(),
                );
            }
            cmp.validate().map_err(|err| err.to_string())?;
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
            | "cancel_run"
            | "cancel"
            | "pause_run"
            | "pause"
            | "resume_run"
            | "resume"
            | "handoff_accept"
            | "handoff.accept"
            | "handoff_reject"
            | "handoff.reject"
            | "send_message"
            | "governed_todo_fan_out"
            | "delivery_approve"
            | "delivery_hold"
            | "delivery_reject"
            | "review_approve"
            | "review_request_revision"
            | "review_escalate"
            | "rollback_admit"
            | "durable_decision_respond"
            | "durable_decision_resume"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOperation {
    Cancel,
    Pause,
    Resume,
    HandoffAccept,
    HandoffReject,
    GovernedTodoFanOut,
    DeliveryApprove,
    DeliveryHold,
    DeliveryReject,
    ReviewApprove,
    ReviewRequestRevision,
    ReviewEscalate,
    RollbackAdmit,
}

impl ActionOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cancel => "cancel",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::HandoffAccept => "handoff_accept",
            Self::HandoffReject => "handoff_reject",
            Self::GovernedTodoFanOut => "governed_todo_fan_out",
            Self::DeliveryApprove => "delivery_approve",
            Self::DeliveryHold => "delivery_hold",
            Self::DeliveryReject => "delivery_reject",
            Self::ReviewApprove => "review_approve",
            Self::ReviewRequestRevision => "review_request_revision",
            Self::ReviewEscalate => "review_escalate",
            Self::RollbackAdmit => "rollback_admit",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cancel => "Cancel run",
            Self::Pause => "Pause run",
            Self::Resume => "Resume run",
            Self::HandoffAccept => "Accept handoff",
            Self::HandoffReject => "Reject handoff",
            Self::GovernedTodoFanOut => "Per-repo todo fan-out",
            Self::DeliveryApprove => "Scoped delivery approval",
            Self::DeliveryHold => "Hold delivery",
            Self::DeliveryReject => "Reject delivery",
            Self::ReviewApprove => "Approve PR review",
            Self::ReviewRequestRevision => "Request counterexample/revision",
            Self::ReviewEscalate => "Escalate PR review",
            Self::RollbackAdmit => "Admit governed rollback",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_lowercase().as_str() {
            "cancel" | "cancel_run" => Some(Self::Cancel),
            "pause" | "pause_run" => Some(Self::Pause),
            "resume" | "resume_run" => Some(Self::Resume),
            "handoff_accept" | "handoff.accept" | "handoff.accepted" => Some(Self::HandoffAccept),
            "handoff_reject" | "handoff.reject" | "handoff.rejected" => Some(Self::HandoffReject),
            "governed_todo_fan_out" => Some(Self::GovernedTodoFanOut),
            "delivery_approve" => Some(Self::DeliveryApprove),
            "delivery_hold" => Some(Self::DeliveryHold),
            "delivery_reject" => Some(Self::DeliveryReject),
            "review_approve" => Some(Self::ReviewApprove),
            "review_request_revision" => Some(Self::ReviewRequestRevision),
            "review_escalate" => Some(Self::ReviewEscalate),
            "rollback_admit" => Some(Self::RollbackAdmit),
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

/// Canonical receipt-backed acknowledgement for governed human actions.
///
/// Local decision/run/handoff state may only transition to acknowledged after
/// verifying an exact authorized canonical receipt bound to actor, repo,
/// revision, operation, scope, custody, correlation, request ID, and freshness.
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
    pub session_id: Option<String>,
    #[serde(default)]
    pub work_unit_id: Option<String>,
    #[serde(default)]
    pub canonical_ack_sha256: Option<String>,
    #[serde(default)]
    pub authority_basis: Option<String>,
    #[serde(default)]
    pub external_decision_id: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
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
    TimedOut { elapsed_ms: u64 },
}

impl PendingAckLifecycle {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "Requested",
            Self::Acknowledged { .. } => "Acknowledged",
            Self::Rejected { .. } => "Rejected",
            Self::Revoked { .. } => "Revoked",
            Self::Interrupted { .. } => "Interrupted",
            Self::TimedOut { .. } => "Timed out",
        }
    }

    pub fn receipt_state(&self) -> ReceiptState {
        match self {
            Self::Pending => ReceiptState::Requested,
            Self::Acknowledged { .. } => ReceiptState::Acknowledged,
            Self::Rejected { .. } | Self::Revoked { .. } | Self::Interrupted { .. } => {
                ReceiptState::Rejected
            }
            Self::TimedOut { .. } => ReceiptState::TimedOut,
        }
    }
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
    pub session_id: Option<String>,
    #[serde(default)]
    pub work_unit_id: Option<String>,
    #[serde(default)]
    pub decision_id: Option<String>,
    pub requested_at: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub retry_of_request_id: Option<String>,
    pub state: PendingAckLifecycle,
}

impl PendingActionRequest {
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    pub fn with_retry_of(mut self, previous_request_id: impl Into<String>) -> Self {
        self.retry_of_request_id = Some(previous_request_id.into());
        self
    }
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
    #[error("correlation mismatch on {field}: expected {expected}, got {actual}")]
    CorrelationMismatch {
        field: String,
        expected: String,
        actual: String,
    },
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

    /// Expires pending requests whose elapsed wait at `now` (RFC3339 or epoch
    /// timestamp) reaches their configured timeout (`timeout_ms`, defaulting to
    /// `DEFAULT_ACTION_TIMEOUT_MS`). Timed-out requests transition cleanly to
    /// `PendingAckLifecycle::TimedOut` without mutating authoritative governance
    /// state and remain inspectable and safely retryable.
    pub fn expire_timed_out(&mut self, now: &str) -> Vec<String> {
        self.expire_timed_out_with_default(now, DEFAULT_ACTION_TIMEOUT_MS)
    }

    pub fn expire_timed_out_with_default(
        &mut self,
        now: &str,
        default_timeout_ms: u64,
    ) -> Vec<String> {
        let Some(now_ms) = parse_timestamp_unix_ms(now) else {
            return Vec::new();
        };
        let mut expired = Vec::new();
        for req in self.pending.values_mut() {
            if !matches!(req.state, PendingAckLifecycle::Pending) {
                continue;
            }
            let Some(requested_ms) = parse_timestamp_unix_ms(&req.requested_at) else {
                continue;
            };
            if now_ms < requested_ms {
                continue;
            }
            let elapsed_ms = (now_ms - requested_ms) as u64;
            let limit_ms = req.timeout_ms.unwrap_or(default_timeout_ms);
            if elapsed_ms >= limit_ms {
                req.state = PendingAckLifecycle::TimedOut { elapsed_ms };
                expired.push(req.request_id.clone());
            }
        }
        expired
    }

    /// Creates and registers a fresh retry request linked to a timed-out
    /// request while preserving full correlation and subject bindings.
    pub fn retry_timed_out(
        &mut self,
        timed_out_request_id: &str,
        new_request_id: String,
        now_iso: String,
    ) -> Option<PendingActionRequest> {
        let prev = self.pending.get(timed_out_request_id)?.clone();
        if !matches!(prev.state, PendingAckLifecycle::TimedOut { .. }) {
            return None;
        }
        let retried = PendingActionRequest {
            request_id: new_request_id,
            requested_at: now_iso,
            retry_of_request_id: Some(timed_out_request_id.to_string()),
            state: PendingAckLifecycle::Pending,
            ..prev
        };
        self.pending
            .insert(retried.request_id.clone(), retried.clone());
        Some(retried)
    }

    /// Finds the most recent timed-out request for the same intent/operation/decision
    /// so a fresh dispatch can link `retry_of_request_id` automatically.
    pub fn latest_timed_out_for(
        &self,
        intent_id: &str,
        operation: ActionOperation,
        decision_id: Option<&str>,
    ) -> Option<&PendingActionRequest> {
        self.pending.values().rev().find(|req| {
            req.intent_id == intent_id
                && req.operation == operation
                && req.decision_id.as_deref() == decision_id
                && matches!(req.state, PendingAckLifecycle::TimedOut { .. })
        })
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
        if let Some(ref canonical_ack) = ack.canonical_ack_sha256
            && !ActionReceiptAck::is_valid_sha256_hex(canonical_ack)
        {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                "canonical_ack_sha256".to_string(),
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
        if ack.status != ActionAckStatus::Revoked
            && let Some(ref exp) = ack.expires_at
        {
            let Some(exp_ms) = parse_timestamp_unix_ms(exp) else {
                return ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(
                    "expires_at".to_string(),
                ));
            };
            if let Some(issued_ms) = parse_timestamp_unix_ms(&ack.issued_at)
                && exp_ms <= issued_ms
            {
                return ReceiptAckOutcome::Rejected(
                    ReceiptAckRejection::StaleOrUnavailableReceipt(format!("expired at {exp}")),
                );
            }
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

        // Strict cross-repo, subject, actor, and correlation binding validation.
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
        if let Some(ref ack_intent) = ack.intent_id
            && !pending.intent_id.is_empty()
            && ack_intent != &pending.intent_id
        {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::CorrelationMismatch {
                field: "intent_id".to_string(),
                expected: pending.intent_id.clone(),
                actual: ack_intent.clone(),
            });
        }
        if let (Some(expected), Some(actual)) = (&pending.run_id, &ack.run_id)
            && expected != actual
        {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::CorrelationMismatch {
                field: "run_id".to_string(),
                expected: expected.clone(),
                actual: actual.clone(),
            });
        }
        if let (Some(expected), Some(actual)) = (&pending.session_id, &ack.session_id)
            && expected != actual
        {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::CorrelationMismatch {
                field: "session_id".to_string(),
                expected: expected.clone(),
                actual: actual.clone(),
            });
        }
        if let (Some(expected), Some(actual)) = (&pending.work_unit_id, &ack.work_unit_id)
            && expected != actual
        {
            return ReceiptAckOutcome::Rejected(ReceiptAckRejection::CorrelationMismatch {
                field: "work_unit_id".to_string(),
                expected: expected.clone(),
                actual: actual.clone(),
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

        // Reject late receipts for requests that already reached a terminal or timed-out state.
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
                PendingAckLifecycle::TimedOut { elapsed_ms } => {
                    format!("timed_out ({elapsed_ms}ms)")
                }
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

fn parse_timestamp_unix_ms(raw: &str) -> Option<i64> {
    let normalized = normalize_timestamp(raw)?;
    let secs = parse_iso8601_unix_seconds(&normalized)?;
    let mut millis: i64 = 0;
    if let Some(tail) = normalized.get(19..)
        && let Some(after_dot) = tail.strip_prefix('.')
    {
        let digits: String = after_dot
            .chars()
            .take_while(|ch| ch.is_ascii_digit())
            .take(3)
            .collect();
        if !digits.is_empty()
            && let Ok(parsed) = digits.parse::<i64>()
        {
            millis = match digits.len() {
                1 => parsed * 100,
                2 => parsed * 10,
                _ => parsed,
            };
        }
    }
    Some(secs.saturating_mul(1_000).saturating_add(millis))
}

/// Receipt-backed optional human control router.
///
/// Implementations forward optional human intents, conversation messages, and
/// lifecycle controls (`cancel`, `pause`, `resume`, `handoff`) to Pincher (via
/// CLI or HTTP API) and return an explicit `ActionReceipt`. Under Decapod
/// v0.185.0 session-native autonomy, ordinary governed transitions never route
/// through mandatory human approval or passkey/consent endpoints. Callers must
/// NEVER optimistically mutate authoritative governance projections based on a
/// transport receipt alone.
pub trait ActionRouter {
    fn submit_intent(&self, repo: &Path, prompt: &str) -> ActionReceipt;
    fn submit_orchestration_envelope(
        &self,
        repo: &Path,
        envelope: &OrchestrationEnvelope,
    ) -> ActionReceipt {
        self.submit_estate_orchestration_envelope(Some(repo), envelope)
    }
    /// Submit an orchestration envelope with optional repository selection (#40).
    ///
    /// Accepts `repo = None` for estate-level (`All Workspaces`) voice/text intents
    /// without inventing or defaulting to an arbitrary repository.
    fn submit_estate_orchestration_envelope(
        &self,
        repo: Option<&Path>,
        envelope: &OrchestrationEnvelope,
    ) -> ActionReceipt {
        if let Err(err) = envelope.validate() {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: "submit_orchestration_envelope".to_string(),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: envelope.work_id.clone(),
                decision_id: None,
                state: ReceiptState::Rejected,
                message: err.to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        match repo {
            Some(path) => self.submit_intent(path, &envelope.user_prompt),
            None => ActionReceipt {
                request_id: next_request_id(),
                action_kind: "submit_orchestration_envelope".to_string(),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: envelope.work_id.clone(),
                decision_id: None,
                state: ReceiptState::Unavailable,
                message: "Estate-level unselected dispatch is unavailable on this router; no repository invented".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            },
        }
    }
    fn submit_intent_for_todo(&self, repo: &Path, prompt: &str, todo_id: &str) -> ActionReceipt {
        let mut receipt = self.submit_intent(repo, prompt);
        if receipt.work_unit_id.is_none() {
            receipt.work_unit_id = Some(todo_id.to_string());
        }
        receipt
    }
    fn send_message(&self, repo: &Path, run_id: &str, message: &str) -> ActionReceipt;
    fn cancel_run(&self, repo: &Path, run_id: &str) -> ActionReceipt;
    fn pause_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
        ActionReceipt {
            request_id: next_request_id(),
            action_kind: "pause_run".to_string(),
            intent_id: None,
            run_id: Some(run_id.to_string()),
            session_id: None,
            work_unit_id: None,
            decision_id: None,
            state: ReceiptState::Unavailable,
            message: "pause_run not supported by this router".to_string(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }
    fn resume_run(&self, repo: &Path, run_id: &str, message: Option<&str>) -> ActionReceipt;
    fn handoff_accept(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
    ) -> ActionReceipt {
        ActionReceipt {
            request_id: next_request_id(),
            action_kind: "handoff_accept".to_string(),
            intent_id: None,
            run_id: Some(run_id.to_string()),
            session_id: None,
            work_unit_id: None,
            decision_id: Some(handoff_id.to_string()),
            state: ReceiptState::Unavailable,
            message: "handoff_accept not supported by this router".to_string(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }
    fn handoff_reject(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
    ) -> ActionReceipt {
        ActionReceipt {
            request_id: next_request_id(),
            action_kind: "handoff_reject".to_string(),
            intent_id: None,
            run_id: Some(run_id.to_string()),
            session_id: None,
            work_unit_id: None,
            decision_id: Some(handoff_id.to_string()),
            state: ReceiptState::Unavailable,
            message: "handoff_reject not supported by this router".to_string(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }
    fn send_message_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        message: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.send_message(repo, run_id, message)
            .with_correlation(correlation)
    }
    fn cancel_run_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.cancel_run(repo, run_id).with_correlation(correlation)
    }
    fn pause_run_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.pause_run(repo, run_id).with_correlation(correlation)
    }
    fn resume_run_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        message: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.resume_run(repo, run_id, message)
            .with_correlation(correlation)
    }
    fn handoff_accept_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.handoff_accept(repo, run_id, handoff_id, comment)
            .with_correlation(correlation)
    }
    fn handoff_reject_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.handoff_reject(repo, run_id, handoff_id, comment)
            .with_correlation(correlation)
    }
    fn submit_contextual_request(&self, repo: &Path, request: &ContextualRequest) -> ActionReceipt {
        if let Err(err) = request.validate() {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: format!("contextual.{}", request.mode.as_str()),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: None,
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
                session_id: None,
                work_unit_id: None,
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
        correlation: Option<&ActionCorrelation>,
        reason: String,
    ) -> ActionReceipt {
        ActionReceipt {
            request_id: correlation
                .and_then(|c| c.request_id.clone())
                .unwrap_or_else(next_request_id),
            action_kind: action_kind.to_string(),
            intent_id: correlation.and_then(|c| c.intent_id.clone()),
            run_id: run_id
                .map(str::to_owned)
                .or_else(|| correlation.and_then(|c| c.run_id.clone())),
            session_id: correlation.and_then(|c| c.session_id.clone()),
            work_unit_id: correlation.and_then(|c| c.work_unit_id.clone()),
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
            return self.rejected_read_only("submit_intent", None, None, None, reason);
        }
        self.inner.submit_intent(repo, prompt)
    }

    fn submit_orchestration_envelope(
        &self,
        repo: &Path,
        envelope: &OrchestrationEnvelope,
    ) -> ActionReceipt {
        self.submit_estate_orchestration_envelope(Some(repo), envelope)
    }

    fn submit_estate_orchestration_envelope(
        &self,
        repo: Option<&Path>,
        envelope: &OrchestrationEnvelope,
    ) -> ActionReceipt {
        if let Err(err) = envelope.validate() {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: "submit_orchestration_envelope".to_string(),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: envelope.work_id.clone(),
                decision_id: None,
                state: ReceiptState::Rejected,
                message: err.to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        if envelope.interaction_mode.requires_governed_change_mode()
            && let Err(reason) = enforce_request_mode(self.mode, "submit_intent")
        {
            let corr = ActionCorrelation {
                work_unit_id: envelope.work_id.clone(),
                ..ActionCorrelation::default()
            };
            return self.rejected_read_only(
                "submit_orchestration_envelope",
                None,
                None,
                Some(&corr),
                reason,
            );
        }
        self.inner
            .submit_estate_orchestration_envelope(repo, envelope)
    }

    fn submit_intent_for_todo(&self, repo: &Path, prompt: &str, todo_id: &str) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "submit_intent") {
            let corr = ActionCorrelation {
                work_unit_id: Some(todo_id.to_string()),
                ..ActionCorrelation::default()
            };
            return self.rejected_read_only(
                "submit_intent_for_todo",
                None,
                None,
                Some(&corr),
                reason,
            );
        }
        self.inner.submit_intent_for_todo(repo, prompt, todo_id)
    }

    fn send_message(&self, repo: &Path, run_id: &str, message: &str) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "send_message") {
            return self.rejected_read_only("send_message", Some(run_id), None, None, reason);
        }
        self.inner.send_message(repo, run_id, message)
    }

    fn send_message_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        message: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "send_message") {
            return self.rejected_read_only(
                "send_message",
                Some(run_id),
                None,
                Some(correlation),
                reason,
            );
        }
        self.inner
            .send_message_correlated(repo, run_id, message, correlation)
    }

    fn cancel_run(&self, repo: &Path, run_id: &str) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "cancel_run") {
            return self.rejected_read_only("cancel_run", Some(run_id), None, None, reason);
        }
        self.inner.cancel_run(repo, run_id)
    }

    fn cancel_run_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "cancel_run") {
            return self.rejected_read_only(
                "cancel_run",
                Some(run_id),
                None,
                Some(correlation),
                reason,
            );
        }
        self.inner.cancel_run_correlated(repo, run_id, correlation)
    }

    fn pause_run(&self, repo: &Path, run_id: &str) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "pause_run") {
            return self.rejected_read_only("pause_run", Some(run_id), None, None, reason);
        }
        self.inner.pause_run(repo, run_id)
    }

    fn pause_run_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "pause_run") {
            return self.rejected_read_only(
                "pause_run",
                Some(run_id),
                None,
                Some(correlation),
                reason,
            );
        }
        self.inner.pause_run_correlated(repo, run_id, correlation)
    }

    fn resume_run(&self, repo: &Path, run_id: &str, message: Option<&str>) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "resume_run") {
            return self.rejected_read_only("resume_run", Some(run_id), None, None, reason);
        }
        self.inner.resume_run(repo, run_id, message)
    }

    fn resume_run_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        message: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "resume_run") {
            return self.rejected_read_only(
                "resume_run",
                Some(run_id),
                None,
                Some(correlation),
                reason,
            );
        }
        self.inner
            .resume_run_correlated(repo, run_id, message, correlation)
    }

    fn handoff_accept(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
    ) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "handoff_accept") {
            return self.rejected_read_only(
                "handoff_accept",
                Some(run_id),
                Some(handoff_id),
                None,
                reason,
            );
        }
        self.inner.handoff_accept(repo, run_id, handoff_id, comment)
    }

    fn handoff_accept_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "handoff_accept") {
            return self.rejected_read_only(
                "handoff_accept",
                Some(run_id),
                Some(handoff_id),
                Some(correlation),
                reason,
            );
        }
        self.inner
            .handoff_accept_correlated(repo, run_id, handoff_id, comment, correlation)
    }

    fn handoff_reject(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
    ) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "handoff_reject") {
            return self.rejected_read_only(
                "handoff_reject",
                Some(run_id),
                Some(handoff_id),
                None,
                reason,
            );
        }
        self.inner.handoff_reject(repo, run_id, handoff_id, comment)
    }

    fn handoff_reject_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        if let Err(reason) = enforce_request_mode(self.mode, "handoff_reject") {
            return self.rejected_read_only(
                "handoff_reject",
                Some(run_id),
                Some(handoff_id),
                Some(correlation),
                reason,
            );
        }
        self.inner
            .handoff_reject_correlated(repo, run_id, handoff_id, comment, correlation)
    }

    fn submit_contextual_request(&self, repo: &Path, request: &ContextualRequest) -> ActionReceipt {
        if self.mode == RequestMode::ReadOnly && request.mode == RequestMode::GovernedChange {
            return self.rejected_read_only(
                "governed_change",
                None,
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
        correlation: Option<&ActionCorrelation>,
    ) -> ActionReceipt {
        ActionReceipt {
            request_id: correlation
                .and_then(|c| c.request_id.clone())
                .unwrap_or_else(next_request_id),
            action_kind: action_kind.to_string(),
            intent_id: correlation.and_then(|c| c.intent_id.clone()),
            run_id: run_id
                .map(str::to_owned)
                .or_else(|| correlation.and_then(|c| c.run_id.clone())),
            session_id: correlation.and_then(|c| c.session_id.clone()),
            work_unit_id: correlation.and_then(|c| c.work_unit_id.clone()),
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
        self.unavailable("submit_intent", None, None, None)
    }

    fn submit_orchestration_envelope(
        &self,
        _repo: &Path,
        envelope: &OrchestrationEnvelope,
    ) -> ActionReceipt {
        self.submit_estate_orchestration_envelope(None, envelope)
    }

    fn submit_estate_orchestration_envelope(
        &self,
        _repo: Option<&Path>,
        envelope: &OrchestrationEnvelope,
    ) -> ActionReceipt {
        let corr = ActionCorrelation {
            work_unit_id: envelope.work_id.clone(),
            ..ActionCorrelation::default()
        };
        self.unavailable("submit_orchestration_envelope", None, None, Some(&corr))
    }

    fn submit_intent_for_todo(&self, _repo: &Path, _prompt: &str, todo_id: &str) -> ActionReceipt {
        let corr = ActionCorrelation {
            work_unit_id: Some(todo_id.to_string()),
            ..ActionCorrelation::default()
        };
        self.unavailable("submit_intent_for_todo", None, None, Some(&corr))
    }

    fn send_message(&self, _repo: &Path, run_id: &str, _message: &str) -> ActionReceipt {
        self.unavailable("send_message", Some(run_id), None, None)
    }

    fn send_message_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        _message: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.unavailable("send_message", Some(run_id), None, Some(correlation))
    }

    fn cancel_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
        self.unavailable("cancel_run", Some(run_id), None, None)
    }

    fn cancel_run_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.unavailable("cancel_run", Some(run_id), None, Some(correlation))
    }

    fn pause_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
        self.unavailable("pause_run", Some(run_id), None, None)
    }

    fn pause_run_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.unavailable("pause_run", Some(run_id), None, Some(correlation))
    }

    fn resume_run(&self, _repo: &Path, run_id: &str, _message: Option<&str>) -> ActionReceipt {
        self.unavailable("resume_run", Some(run_id), None, None)
    }

    fn resume_run_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        _message: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.unavailable("resume_run", Some(run_id), None, Some(correlation))
    }

    fn handoff_accept(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
    ) -> ActionReceipt {
        self.unavailable("handoff_accept", Some(run_id), Some(handoff_id), None)
    }

    fn handoff_accept_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.unavailable(
            "handoff_accept",
            Some(run_id),
            Some(handoff_id),
            Some(correlation),
        )
    }

    fn handoff_reject(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
    ) -> ActionReceipt {
        self.unavailable("handoff_reject", Some(run_id), Some(handoff_id), None)
    }

    fn handoff_reject_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.unavailable(
            "handoff_reject",
            Some(run_id),
            Some(handoff_id),
            Some(correlation),
        )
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
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Rejected,
                message: err,
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        self.unavailable(
            &format!("contextual.{}", request.mode.as_str()),
            None,
            None,
            None,
        )
    }
}

#[derive(Debug, Clone)]
pub struct PincherActionRouter {
    pub pincher_bin: Option<PathBuf>,
    pub pincher_url: Option<String>,
    pub auth_token: Option<String>,
    pub http_timeout_ms: u64,
    pub http_connect_timeout_ms: u64,
    pub http_read_timeout_ms: u64,
    pub local_only: bool,
}

/// Alias for `PincherActionRouter` used by host-contract callers.
pub type ActionExecutor = PincherActionRouter;

/// Alias for `PincherActionRouter` emphasizing HTTP action execution & timeout configuration.
pub type PincherActionExecutor = PincherActionRouter;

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
            http_timeout_ms: DEFAULT_HTTP_READ_TIMEOUT_MS,
            http_connect_timeout_ms: DEFAULT_HTTP_CONNECT_TIMEOUT_MS,
            http_read_timeout_ms: DEFAULT_HTTP_READ_TIMEOUT_MS,
            local_only: false,
        }
    }

    pub fn with_http_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.http_timeout_ms = timeout_ms;
        self.http_connect_timeout_ms = timeout_ms;
        self.http_read_timeout_ms = timeout_ms;
        self
    }

    pub fn with_connect_timeout_ms(mut self, connect_timeout_ms: u64) -> Self {
        self.http_connect_timeout_ms = connect_timeout_ms;
        self
    }

    pub fn with_read_timeout_ms(mut self, read_timeout_ms: u64) -> Self {
        self.http_read_timeout_ms = read_timeout_ms;
        self.http_timeout_ms = read_timeout_ms;
        self
    }

    pub fn with_timeouts_ms(mut self, connect_timeout_ms: u64, read_timeout_ms: u64) -> Self {
        self.http_connect_timeout_ms = connect_timeout_ms;
        self.http_read_timeout_ms = read_timeout_ms;
        self.http_timeout_ms = read_timeout_ms;
        self
    }

    pub fn with_local_only(mut self, local_only: bool) -> Self {
        self.local_only = local_only;
        self
    }

    pub fn client(&self) -> Result<PincherClient, PincherClientError> {
        let url = self
            .pincher_url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .ok_or(PincherClientError::NotConfigured)?;
        Ok(PincherClient::new(url, self.auth_token.clone())
            .with_timeouts_ms(self.http_connect_timeout_ms, self.http_read_timeout_ms)
            .with_local_only(self.local_only))
    }

    /// Pass-through query for Pincher's live model catalog (`GET /v1/models`).
    pub fn fetch_models(&self) -> Result<ModelCatalogResponse, PincherClientError> {
        self.client()?.fetch_models()
    }

    /// Pass-through query for Pincher's active provider status (`GET /v1/provider`).
    pub fn fetch_provider_status(&self) -> Result<ProviderStatusSnapshot, PincherClientError> {
        self.client()?.fetch_provider_status()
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
        let corr = ActionCorrelation {
            run_id: run_id.map(str::to_owned),
            ..ActionCorrelation::default()
        };
        self.post_http_correlated(endpoint, body, action_kind, decision_id, &corr)
    }

    fn post_http_correlated(
        &self,
        endpoint: &str,
        mut body: Value,
        action_kind: &str,
        decision_id: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        let request_id = correlation
            .request_id
            .clone()
            .or_else(|| {
                body.get("request_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(next_request_id);
        if let Some(obj) = body.as_object_mut() {
            obj.entry("request_id".to_string())
                .or_insert_with(|| json!(request_id));
            if let Some(ref intent_id) = correlation.intent_id {
                obj.entry("intent_id".to_string())
                    .or_insert_with(|| json!(intent_id));
            }
            if let Some(ref session_id) = correlation.session_id {
                obj.entry("session_id".to_string())
                    .or_insert_with(|| json!(session_id));
            }
            if let Some(ref work_unit_id) = correlation.work_unit_id {
                obj.entry("work_unit_id".to_string())
                    .or_insert_with(|| json!(work_unit_id));
            }
            if let Some(ref actor) = correlation.actor {
                obj.entry("actor".to_string())
                    .or_insert_with(|| json!(actor));
            }
            if let Some(ref custody_id) = correlation.custody_id {
                obj.entry("custody_id".to_string())
                    .or_insert_with(|| json!(custody_id));
            }
        }

        let Some(base_url) = self.pincher_url.as_deref() else {
            return ActionReceipt {
                request_id,
                action_kind: action_kind.to_string(),
                intent_id: correlation.intent_id.clone(),
                run_id: correlation.run_id.clone(),
                session_id: correlation.session_id.clone(),
                work_unit_id: correlation.work_unit_id.clone(),
                decision_id: decision_id.map(str::to_owned),
                state: ReceiptState::Unavailable,
                message: "pincher_url not configured".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        };

        if self.local_only
            && let Err(err) = validate_loopback_url(base_url)
        {
            return ActionReceipt {
                request_id,
                action_kind: action_kind.to_string(),
                intent_id: correlation.intent_id.clone(),
                run_id: correlation.run_id.clone(),
                session_id: correlation.session_id.clone(),
                work_unit_id: correlation.work_unit_id.clone(),
                decision_id: decision_id.map(str::to_owned),
                state: ReceiptState::Rejected,
                message: err.to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }

        let url = format!("{}{}", base_url.trim_end_matches('/'), endpoint);
        let mut cfg = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_millis(self.http_connect_timeout_ms)))
            .timeout_recv_response(Some(Duration::from_millis(self.http_read_timeout_ms)))
            .timeout_recv_body(Some(Duration::from_millis(self.http_read_timeout_ms)))
            .http_status_as_error(false);
        if self.local_only {
            cfg = cfg.max_redirects(0);
        }
        let agent = cfg.build().new_agent();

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
                    .and_then(|v| {
                        v.get("intent_id")
                            .or_else(|| v.pointer("/summary/intent_id"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_owned)
                    .or_else(|| correlation.intent_id.clone());
                let remote_run_id = parsed
                    .as_ref()
                    .and_then(|v| {
                        v.get("run_id")
                            .or_else(|| v.pointer("/summary/run_id"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_owned)
                    .or_else(|| correlation.run_id.clone());
                let session_id = parsed
                    .as_ref()
                    .and_then(|v| {
                        v.get("session_id")
                            .or_else(|| v.get("decapod_session_id"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_owned)
                    .or_else(|| correlation.session_id.clone());
                let work_unit_id = parsed
                    .as_ref()
                    .and_then(|v| v.get("work_unit_id").and_then(Value::as_str))
                    .map(str::to_owned)
                    .or_else(|| correlation.work_unit_id.clone());
                let error_code = parsed.as_ref().and_then(|v| {
                    v.get("code")
                        .or_else(|| v.pointer("/error/code"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
                let raw_msg = parsed
                    .as_ref()
                    .and_then(|v| {
                        v.get("message")
                            .or_else(|| v.get("error").and_then(|e| e.get("message").or(Some(e))))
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
                let msg = match error_code {
                    Some(code) if !raw_msg.contains(code) => format!("{code}: {raw_msg}"),
                    _ => raw_msg,
                };

                let state = match status {
                    200..=201 | 204 => ReceiptState::Acknowledged,
                    202 => ReceiptState::Requested,
                    408 | 504 => ReceiptState::TimedOut,
                    404 | 501 | 502 | 503 => ReceiptState::Unavailable,
                    400..=599 => ReceiptState::Rejected,
                    _ => ReceiptState::Unavailable,
                };

                ActionReceipt {
                    request_id: remote_req_id,
                    action_kind: action_kind.to_string(),
                    intent_id,
                    run_id: remote_run_id,
                    session_id,
                    work_unit_id,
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
                    intent_id: correlation.intent_id.clone(),
                    run_id: correlation.run_id.clone(),
                    session_id: correlation.session_id.clone(),
                    work_unit_id: correlation.work_unit_id.clone(),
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
        let corr = ActionCorrelation {
            run_id: run_id.map(str::to_owned),
            ..ActionCorrelation::default()
        };
        self.run_cli_correlated(args, action_kind, decision_id, &corr)
    }

    fn run_cli_correlated(
        &self,
        args: &[String],
        action_kind: &str,
        decision_id: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        let request_id = correlation
            .request_id
            .clone()
            .unwrap_or_else(next_request_id);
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
                    .and_then(|v| {
                        v.get("intent_id")
                            .or_else(|| v.pointer("/summary/intent_id"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_owned)
                    .or_else(|| correlation.intent_id.clone());
                let remote_run_id = parsed
                    .as_ref()
                    .and_then(|v| {
                        v.get("run_id")
                            .or_else(|| v.pointer("/summary/run_id"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_owned)
                    .or_else(|| correlation.run_id.clone());
                let session_id = parsed
                    .as_ref()
                    .and_then(|v| {
                        v.get("session_id")
                            .or_else(|| v.get("decapod_session_id"))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_owned)
                    .or_else(|| correlation.session_id.clone());
                let work_unit_id = parsed
                    .as_ref()
                    .and_then(|v| v.get("work_unit_id").and_then(Value::as_str))
                    .map(str::to_owned)
                    .or_else(|| correlation.work_unit_id.clone());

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
                        session_id,
                        work_unit_id,
                        decision_id: decision_id.map(str::to_owned),
                        state: ReceiptState::Acknowledged,
                        message: msg,
                        timestamp: now_iso8601(),
                        authoritative: false,
                    }
                } else {
                    let error_code = parsed.as_ref().and_then(|v| {
                        v.get("code")
                            .or_else(|| v.pointer("/error/code"))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    });
                    let raw_msg = if !stderr.is_empty() {
                        stderr
                    } else if !stdout.is_empty() {
                        stdout
                    } else {
                        format!("Pincher CLI exited {:?}", output.status.code())
                    };
                    let msg = match error_code {
                        Some(code) if !raw_msg.contains(code) => format!("{code}: {raw_msg}"),
                        _ => raw_msg,
                    };
                    ActionReceipt {
                        request_id: remote_req_id,
                        action_kind: action_kind.to_string(),
                        intent_id,
                        run_id: remote_run_id,
                        session_id,
                        work_unit_id,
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
                intent_id: correlation.intent_id.clone(),
                run_id: correlation.run_id.clone(),
                session_id: correlation.session_id.clone(),
                work_unit_id: correlation.work_unit_id.clone(),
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
                session_id: None,
                work_unit_id: None,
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

    fn submit_orchestration_envelope(
        &self,
        repo: &Path,
        envelope: &OrchestrationEnvelope,
    ) -> ActionReceipt {
        self.submit_estate_orchestration_envelope(Some(repo), envelope)
    }

    fn submit_estate_orchestration_envelope(
        &self,
        repo: Option<&Path>,
        envelope: &OrchestrationEnvelope,
    ) -> ActionReceipt {
        if let Err(err) = envelope.validate() {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: "submit_orchestration_envelope".to_string(),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: envelope.work_id.clone(),
                decision_id: None,
                state: ReceiptState::Rejected,
                message: err.to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        if self.pincher_url.is_some() {
            let endpoint = match envelope.interaction_mode {
                crate::orchestration::InteractionMode::ReadOnlyInquiry => "/v1/explain",
                crate::orchestration::InteractionMode::Clarification
                | crate::orchestration::InteractionMode::GovernedExecution => "/v1/intents",
            };
            let repo_val = match repo {
                Some(path) => Value::String(path.to_string_lossy().to_string()),
                None => Value::Null,
            };
            let mut receipt = self.post_http(
                endpoint,
                json!({
                    "repo": repo_val,
                    "scope": if repo.is_none() { "estate_unselected" } else { "repository" },
                    "interaction_mode": envelope.interaction_mode.as_str(),
                    "prompt": envelope.user_prompt,
                    "orchestration_envelope": envelope,
                }),
                "submit_orchestration_envelope",
                None,
                None,
            );
            if receipt.work_unit_id.is_none() {
                receipt.work_unit_id = envelope.work_id.clone();
            }
            return receipt;
        }
        match repo {
            Some(path) => self.submit_intent(path, &envelope.user_prompt),
            None => ActionReceipt {
                request_id: next_request_id(),
                action_kind: "submit_orchestration_envelope".to_string(),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: envelope.work_id.clone(),
                decision_id: None,
                state: ReceiptState::Unavailable,
                message: "Estate-level unselected dispatch requires a Pincher HTTP endpoint; no repository invented".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            },
        }
    }

    fn submit_intent_for_todo(&self, repo: &Path, prompt: &str, todo_id: &str) -> ActionReceipt {
        let trimmed_prompt = prompt.trim();
        let trimmed_todo = todo_id.trim();
        if trimmed_prompt.is_empty() {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: "submit_intent_for_todo".to_string(),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: (!trimmed_todo.is_empty()).then(|| trimmed_todo.to_string()),
                decision_id: None,
                state: ReceiptState::Rejected,
                message: "Intent prompt cannot be empty".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        if trimmed_todo.is_empty()
            || trimmed_todo.starts_with('-')
            || trimmed_todo
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return ActionReceipt {
                request_id: next_request_id(),
                action_kind: "submit_intent_for_todo".to_string(),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Rejected,
                message: "Invalid todo_id for Pincher intent submission".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        let corr = ActionCorrelation {
            work_unit_id: Some(trimmed_todo.to_string()),
            ..ActionCorrelation::default()
        };
        if self.pincher_url.is_some() {
            return self.post_http_correlated(
                "/v1/intents",
                json!({
                    "repo": repo.to_string_lossy(),
                    "prompt": trimmed_prompt,
                    "todo_id": trimmed_todo,
                }),
                "submit_intent_for_todo",
                None,
                &corr,
            );
        }
        let args = vec![
            "run".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--prompt".to_string(),
            trimmed_prompt.to_string(),
            "--todo-id".to_string(),
            trimmed_todo.to_string(),
            "--json".to_string(),
        ];
        self.run_cli_correlated(&args, "submit_intent_for_todo", None, &corr)
    }

    fn send_message(&self, repo: &Path, run_id: &str, message: &str) -> ActionReceipt {
        let corr = ActionCorrelation {
            run_id: Some(run_id.to_string()),
            ..ActionCorrelation::default()
        };
        self.send_message_correlated(repo, run_id, message, &corr)
    }

    fn send_message_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        message: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        let trimmed = message.trim();
        let mut corr = correlation.clone();
        if corr.run_id.is_none() {
            corr.run_id = Some(run_id.to_string());
        }
        let request_id = corr.request_id.clone().unwrap_or_else(next_request_id);
        corr.request_id = Some(request_id.clone());

        if trimmed.is_empty() {
            return ActionReceipt {
                request_id,
                action_kind: "send_message".to_string(),
                intent_id: corr.intent_id,
                run_id: corr.run_id,
                session_id: corr.session_id,
                work_unit_id: corr.work_unit_id,
                decision_id: None,
                state: ReceiptState::Rejected,
                message: "Message cannot be empty".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        if self.pincher_url.is_some() {
            return self.post_http_correlated(
                &format!("/v1/runs/{run_id}/message"),
                json!({
                    "repo": repo.to_string_lossy(),
                    "message": trimmed,
                    "request_id": request_id,
                }),
                "send_message",
                None,
                &corr,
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
        self.run_cli_correlated(&args, "send_message", None, &corr)
    }

    fn cancel_run(&self, repo: &Path, run_id: &str) -> ActionReceipt {
        let corr = ActionCorrelation {
            run_id: Some(run_id.to_string()),
            ..ActionCorrelation::default()
        };
        self.cancel_run_correlated(repo, run_id, &corr)
    }

    fn cancel_run_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        let mut corr = correlation.clone();
        if corr.run_id.is_none() {
            corr.run_id = Some(run_id.to_string());
        }
        let request_id = corr.request_id.clone().unwrap_or_else(next_request_id);
        corr.request_id = Some(request_id.clone());

        if self.pincher_url.is_some() {
            return self.post_http_correlated(
                &format!("/v1/runs/{run_id}/cancel"),
                json!({
                    "repo": repo.to_string_lossy(),
                    "request_id": request_id,
                    "subject_rev": corr.subject_rev,
                }),
                "cancel_run",
                None,
                &corr,
            );
        }
        let args = vec![
            "cancel".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--run-id".to_string(),
            run_id.to_string(),
        ];
        self.run_cli_correlated(&args, "cancel_run", None, &corr)
    }

    fn pause_run(&self, repo: &Path, run_id: &str) -> ActionReceipt {
        let corr = ActionCorrelation {
            run_id: Some(run_id.to_string()),
            ..ActionCorrelation::default()
        };
        self.pause_run_correlated(repo, run_id, &corr)
    }

    fn pause_run_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        let mut corr = correlation.clone();
        if corr.run_id.is_none() {
            corr.run_id = Some(run_id.to_string());
        }
        let request_id = corr.request_id.clone().unwrap_or_else(next_request_id);
        corr.request_id = Some(request_id.clone());

        if self.pincher_url.is_some() {
            return self.post_http_correlated(
                &format!("/v1/runs/{run_id}/pause"),
                json!({
                    "repo": repo.to_string_lossy(),
                    "request_id": request_id,
                    "subject_rev": corr.subject_rev,
                }),
                "pause_run",
                None,
                &corr,
            );
        }
        let args = vec![
            "pause".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--run-id".to_string(),
            run_id.to_string(),
            "--json".to_string(),
        ];
        self.run_cli_correlated(&args, "pause_run", None, &corr)
    }

    fn resume_run(&self, repo: &Path, run_id: &str, message: Option<&str>) -> ActionReceipt {
        let corr = ActionCorrelation {
            run_id: Some(run_id.to_string()),
            ..ActionCorrelation::default()
        };
        self.resume_run_correlated(repo, run_id, message, &corr)
    }

    fn resume_run_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        message: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        let mut corr = correlation.clone();
        if corr.run_id.is_none() {
            corr.run_id = Some(run_id.to_string());
        }
        let request_id = corr.request_id.clone().unwrap_or_else(next_request_id);
        corr.request_id = Some(request_id.clone());

        if self.pincher_url.is_some() {
            let mut body = json!({
                "repo": repo.to_string_lossy(),
                "request_id": request_id,
                "subject_rev": corr.subject_rev,
            });
            if let Some(m) = message.filter(|s| !s.trim().is_empty()) {
                body["message"] = json!(m.trim());
            }
            return self.post_http_correlated(
                &format!("/v1/runs/{run_id}/resume"),
                body,
                "resume_run",
                None,
                &corr,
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
        self.run_cli_correlated(&args, "resume_run", None, &corr)
    }

    fn handoff_accept(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
    ) -> ActionReceipt {
        let corr = ActionCorrelation {
            run_id: Some(run_id.to_string()),
            ..ActionCorrelation::default()
        };
        self.handoff_accept_correlated(repo, run_id, handoff_id, comment, &corr)
    }

    fn handoff_accept_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        let mut corr = correlation.clone();
        if corr.run_id.is_none() {
            corr.run_id = Some(run_id.to_string());
        }
        let request_id = corr.request_id.clone().unwrap_or_else(next_request_id);
        corr.request_id = Some(request_id.clone());

        if self.pincher_url.is_some() {
            let mut body = json!({
                "repo": repo.to_string_lossy(),
                "handoff_id": handoff_id,
                "action": "accept",
                "request_id": request_id,
                "subject_rev": corr.subject_rev,
            });
            if let Some(c) = comment.filter(|s| !s.trim().is_empty()) {
                body["comment"] = json!(c.trim());
            }
            return self.post_http_correlated(
                &format!("/v1/runs/{run_id}/handoff"),
                body,
                "handoff_accept",
                Some(handoff_id),
                &corr,
            );
        }
        let mut args = vec![
            "handoff".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--run-id".to_string(),
            run_id.to_string(),
            "--handoff-id".to_string(),
            handoff_id.to_string(),
            "--action".to_string(),
            "accept".to_string(),
        ];
        if let Some(c) = comment.filter(|s| !s.trim().is_empty()) {
            args.push("--comment".to_string());
            args.push(c.trim().to_string());
        }
        args.push("--json".to_string());
        self.run_cli_correlated(&args, "handoff_accept", Some(handoff_id), &corr)
    }

    fn handoff_reject(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
    ) -> ActionReceipt {
        let corr = ActionCorrelation {
            run_id: Some(run_id.to_string()),
            ..ActionCorrelation::default()
        };
        self.handoff_reject_correlated(repo, run_id, handoff_id, comment, &corr)
    }

    fn handoff_reject_correlated(
        &self,
        repo: &Path,
        run_id: &str,
        handoff_id: &str,
        comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        let mut corr = correlation.clone();
        if corr.run_id.is_none() {
            corr.run_id = Some(run_id.to_string());
        }
        let request_id = corr.request_id.clone().unwrap_or_else(next_request_id);
        corr.request_id = Some(request_id.clone());

        if self.pincher_url.is_some() {
            let mut body = json!({
                "repo": repo.to_string_lossy(),
                "handoff_id": handoff_id,
                "action": "reject",
                "request_id": request_id,
                "subject_rev": corr.subject_rev,
            });
            if let Some(c) = comment.filter(|s| !s.trim().is_empty()) {
                body["comment"] = json!(c.trim());
            }
            return self.post_http_correlated(
                &format!("/v1/runs/{run_id}/handoff"),
                body,
                "handoff_reject",
                Some(handoff_id),
                &corr,
            );
        }
        let mut args = vec![
            "handoff".to_string(),
            "--repo".to_string(),
            repo.to_string_lossy().into_owned(),
            "--run-id".to_string(),
            run_id.to_string(),
            "--handoff-id".to_string(),
            handoff_id.to_string(),
            "--action".to_string(),
            "reject".to_string(),
        ];
        if let Some(c) = comment.filter(|s| !s.trim().is_empty()) {
            args.push("--comment".to_string());
            args.push(c.trim().to_string());
        }
        args.push("--json".to_string());
        self.run_cli_correlated(&args, "handoff_reject", Some(handoff_id), &corr)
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
                    session_id: None,
                    work_unit_id: None,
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
            if let Some(cmp) = &request.comparison {
                body["comparison_context"] = serde_json::to_value(cmp).unwrap_or(Value::Null);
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
        if let Some(cmp) = &request.comparison
            && let Ok(serialized) = serde_json::to_string(cmp)
        {
            args.push("--comparison-context".to_string());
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
        let receipt = router.pause_run(Path::new("."), "run-1");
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
