//! Independent-sender thread scope, bounded notification coalescing, targeted
//! authenticated interruption, and out-of-order reconciliation (#35).
//!
//! Extends `#34` (`ticket_intake`) and Amnion's existing thread/attention
//! projection without adding a collaboration service or a new agent loop.
//!
//! Core invariants:
//! - Preserves canonical sender, origin source, delivery source, reply chain,
//!   relay, alias, and thread identity across local and supported remote adapters.
//! - Keeps unverified notifications strictly distinct from authorized intent:
//!   aliases, mentions, room membership, relays, unknown sources, or correlated
//!   events alone NEVER grant authorization or commission work.
//! - Coalesces harmless repeated notifications within a bounded time window and
//!   hard per-bucket cap so suppression is never unbounded.
//! - Isolates independent task/thread scopes so urgent authenticated intent
//!   changes interrupt ONLY the targeted thread, never unrelated work.
//! - Reconciles duplicate, reordered, delayed, cancelled, and stale-source
//!   events with stable `input_id` identity and order-independent supersession.
//! - Blocks raw transcript broadcasts, unsolicited work, and fabricated
//!   completion while keeping routine authorized work agent-directed without
//!   mandatory human approval routing.

use crate::events::{
    SourceEvent, SourceFreshness, SourceType, contains_sensitive_material,
    parse_iso8601_unix_seconds, redact_secrets, timestamp_is_plausible,
};
use crate::pincher_adapter::sha256_hex;
use crate::ticket_intake::ExternalSignalEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const THREAD_INTERACTION_SCHEMA_V1: &str = "decapod.thread.interaction.v1";

const FORBIDDEN_TRANSCRIPT_KEYS: [&str; 7] = [
    "transcript",
    "raw_transcript",
    "full_transcript",
    "chat_history",
    "raw_messages",
    "conversation_dump",
    "message_history",
];

/// Canonical sender provenance preserved across direct messages, replies,
/// relays, and display aliases (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderIdentity {
    pub sender_id: String,
    /// Original source where the message originated (preserved across relays).
    pub origin_source: String,
    /// Immediate transport or relay adapter that delivered this event.
    pub delivery_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_or_channel: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_sender_id: Option<String>,
}

impl SenderIdentity {
    pub fn direct(sender_id: impl Into<String>, origin_source: impl Into<String>) -> Self {
        let origin = sanitize_line(&origin_source.into());
        Self {
            sender_id: sanitize_line(&redact_secrets(&sender_id.into())),
            origin_source: origin.clone(),
            delivery_source: origin,
            display_alias: None,
            relayed_by: None,
            room_or_channel: None,
            mentions: Vec::new(),
            reply_to_sender_id: None,
        }
    }

    pub fn with_alias(mut self, alias: impl Into<String>) -> Self {
        let clean = sanitize_line(&redact_secrets(&alias.into()));
        self.display_alias = if clean.is_empty() { None } else { Some(clean) };
        self
    }

    pub fn with_room(mut self, room: impl Into<String>) -> Self {
        let clean = sanitize_line(&redact_secrets(&room.into()));
        self.room_or_channel = if clean.is_empty() { None } else { Some(clean) };
        self
    }

    pub fn with_mentions(mut self, mentions: Vec<String>) -> Self {
        self.mentions = mentions
            .into_iter()
            .map(|m| sanitize_line(&redact_secrets(&m)))
            .filter(|m| !m.is_empty())
            .collect();
        self
    }

    /// Wraps this sender identity as relayed through `relay_actor` / `delivery_source`
    /// while strictly preserving the original `sender_id` and `origin_source`.
    pub fn as_relayed_by(
        mut self,
        relay_actor: impl Into<String>,
        delivery_source: impl Into<String>,
    ) -> Self {
        let relay = sanitize_line(&redact_secrets(&relay_actor.into()));
        if !relay.is_empty() {
            self.relayed_by = Some(relay);
        }
        let delivery = sanitize_line(&delivery_source.into());
        if !delivery.is_empty() {
            self.delivery_source = delivery;
        }
        self
    }

    pub fn as_reply_to(mut self, parent_sender_id: impl Into<String>) -> Self {
        let clean = sanitize_line(&redact_secrets(&parent_sender_id.into()));
        self.reply_to_sender_id = if clean.is_empty() { None } else { Some(clean) };
        self
    }
}

/// Stable conversation/task scope binding a thread to a single repository and intent (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadScope {
    pub thread_id: String,
    pub intent_id: String,
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_input_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_paths: Vec<String>,
}

impl ThreadScope {
    pub fn new(
        thread_id: impl Into<String>,
        intent_id: impl Into<String>,
        repo_id: impl Into<String>,
    ) -> Self {
        Self {
            thread_id: sanitize_line(&thread_id.into()),
            intent_id: sanitize_line(&intent_id.into()),
            repo_id: sanitize_line(&repo_id.into()),
            task_id: None,
            parent_input_id: None,
            correlation_id: None,
            scope_paths: Vec::new(),
        }
    }

    pub fn with_task_id(mut self, task_id: impl Into<String>) -> Self {
        let clean = sanitize_line(&task_id.into());
        self.task_id = if clean.is_empty() { None } else { Some(clean) };
        self
    }

    pub fn with_parent_input_id(mut self, parent_id: impl Into<String>) -> Self {
        let clean = sanitize_line(&parent_id.into());
        self.parent_input_id = if clean.is_empty() { None } else { Some(clean) };
        self
    }

    pub fn with_correlation_id(mut self, correlation_id: impl Into<String>) -> Self {
        let clean = sanitize_line(&correlation_id.into());
        self.correlation_id = if clean.is_empty() { None } else { Some(clean) };
        self
    }

    pub fn with_scope_paths(mut self, paths: Vec<String>) -> Self {
        self.scope_paths = paths
            .into_iter()
            .map(|p| sanitize_line(&p))
            .filter(|p| !p.is_empty())
            .collect();
        self
    }
}

/// Explicit authority evidence accompanying a thread input event (#35).
///
/// Alias matches, mentions, room membership, relays, and correlation IDs alone
/// NEVER establish authorized intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityProofClaim {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated_principal: Option<String>,
    pub authority_source: SourceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_ref: Option<String>,
    #[serde(default)]
    pub alias_match_only: bool,
    #[serde(default)]
    pub mention_only: bool,
    #[serde(default)]
    pub room_member_only: bool,
    #[serde(default)]
    pub correlated_event_only: bool,
}

impl AuthorityProofClaim {
    pub fn unverified(source: SourceType) -> Self {
        Self {
            authenticated_principal: None,
            authority_source: source,
            authorization_ref: None,
            alias_match_only: false,
            mention_only: false,
            room_member_only: false,
            correlated_event_only: false,
        }
    }

    pub fn decapod_authorized(
        principal: impl Into<String>,
        authorization_ref: impl Into<String>,
    ) -> Self {
        Self {
            authenticated_principal: Some(sanitize_line(&principal.into())),
            authority_source: SourceType::Decapod,
            authorization_ref: Some(sanitize_line(&authorization_ref.into())),
            alias_match_only: false,
            mention_only: false,
            room_member_only: false,
            correlated_event_only: false,
        }
    }

    pub fn local_operator_authorized(
        principal: impl Into<String>,
        session_ref: impl Into<String>,
    ) -> Self {
        Self {
            authenticated_principal: Some(sanitize_line(&principal.into())),
            authority_source: SourceType::Pincher,
            authorization_ref: Some(sanitize_line(&session_ref.into())),
            alias_match_only: false,
            mention_only: false,
            room_member_only: false,
            correlated_event_only: false,
        }
    }
}

/// Classification strictly separating verified authorized intent from unverified
/// notifications (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "authority_class", rename_all = "snake_case")]
pub enum SenderAuthorityDecision {
    AuthorizedIntent {
        principal: String,
        authorization_ref: String,
        verified_by: SourceType,
    },
    UnverifiedNotification {
        reason: String,
    },
}

impl SenderAuthorityDecision {
    pub fn is_authorized(&self) -> bool {
        matches!(self, Self::AuthorizedIntent { .. })
    }

    pub fn text_badge(&self) -> &'static str {
        match self {
            Self::AuthorizedIntent { .. } => "[AUTH:INTENT]",
            Self::UnverifiedNotification { .. } => "[UNVER:NOTIF]",
        }
    }
}

/// Fail-closed authority check ensuring aliases, mentions, room membership,
/// relays, unknown sources, wrong repositories, or correlated events alone
/// NEVER grant authorization (#35).
pub fn evaluate_sender_authority(
    sender: &SenderIdentity,
    scope: &ThreadScope,
    proof: &AuthorityProofClaim,
    expected_repo: &str,
    allowed_principals: &BTreeSet<String>,
) -> SenderAuthorityDecision {
    if sender.sender_id.trim().is_empty() || sender.origin_source.trim().is_empty() {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: "missing canonical sender_id or origin_source".to_string(),
        };
    }
    if !repo_ids_match(expected_repo, &scope.repo_id) {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: format!(
                "repository scope mismatch: expected '{}', got '{}'",
                expected_repo, scope.repo_id
            ),
        };
    }
    if matches!(proof.authority_source, SourceType::Unknown(_))
        || sender
            .origin_source
            .to_ascii_lowercase()
            .starts_with("unknown")
    {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: "unknown or unverified source cannot grant authority".to_string(),
        };
    }
    if proof.alias_match_only {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: "display alias match alone does not grant authority".to_string(),
        };
    }
    if proof.mention_only {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: "mention alone does not grant authority".to_string(),
        };
    }
    if proof.room_member_only {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: "room or channel membership alone does not grant authority".to_string(),
        };
    }
    if proof.correlated_event_only {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: "correlated event alone does not grant authority".to_string(),
        };
    }
    if sender.relayed_by.is_some() && proof.authority_source != SourceType::Decapod {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: "relayed message preserves sender/origin but cannot grant authority without canonical Decapod verification".to_string(),
        };
    }

    let Some(principal) = proof
        .authenticated_principal
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: "no authenticated principal present".to_string(),
        };
    };

    let Some(auth_ref) = proof
        .authorization_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: "missing verifiable authorization_ref".to_string(),
        };
    };

    // Authenticated principal MUST match canonical `sender_id` — never just a display alias!
    if principal != sender.sender_id {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: format!(
                "authenticated principal '{}' does not match canonical sender '{}'",
                principal, sender.sender_id
            ),
        };
    }

    if !allowed_principals.is_empty() && !allowed_principals.contains(principal) {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: format!("principal '{principal}' is not authorized for this repository"),
        };
    }

    let trusted_source = match proof.authority_source {
        SourceType::Decapod => true,
        SourceType::Pincher => {
            sender.origin_source == "local_terminal" && sender.relayed_by.is_none()
        }
        SourceType::Fixture | SourceType::Unknown(_) => false,
    };
    if !trusted_source {
        return SenderAuthorityDecision::UnverifiedNotification {
            reason: format!(
                "source '{}' is not an authoritative intent verifier for origin '{}'",
                proof.authority_source.label(),
                sender.origin_source
            ),
        };
    }

    SenderAuthorityDecision::AuthorizedIntent {
        principal: principal.to_string(),
        authorization_ref: auth_ref.to_string(),
        verified_by: proof.authority_source.clone(),
    }
}

/// Kind of event entering a conversation/task thread (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ThreadInputKind {
    Notification {
        category: String,
        summary: String,
        harmless: bool,
    },
    AuthorizedIntentUpdate {
        summary: String,
        urgent: bool,
        interrupts_thread: bool,
    },
    CancelInput {
        target_input_id: String,
        reason: String,
    },
    VerifiedOutcome {
        receipt_id: String,
        candidate_sha: String,
        verified: bool,
        publication_ready: bool,
    },
}

/// Transport-neutral thread input event carrying stable `input_id`, sender/relay/alias
/// identity, thread scope, freshness, and explicit supersession/cancellation metadata (#35).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadInputEvent {
    pub input_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    pub observed_at: String,
    #[serde(default)]
    pub freshness: SourceFreshness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    pub sender: SenderIdentity,
    pub scope: ThreadScope,
    pub authority_proof: AuthorityProofClaim,
    pub kind: ThreadInputKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_input_id: Option<String>,
    #[serde(default)]
    pub cancelled: bool,
    pub payload_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_metadata: Option<Value>,
}

impl ThreadInputEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        input_id: impl Into<String>,
        observed_at: impl Into<String>,
        sender: SenderIdentity,
        scope: ThreadScope,
        authority_proof: AuthorityProofClaim,
        kind: ThreadInputKind,
    ) -> Self {
        let mut ev = Self {
            input_id: sanitize_line(&input_id.into()),
            sequence: None,
            observed_at: observed_at.into().trim().to_string(),
            freshness: SourceFreshness::Fresh,
            source_revision: None,
            sender,
            scope,
            authority_proof,
            kind,
            supersedes_input_id: None,
            cancelled: false,
            payload_sha256: String::new(),
            raw_metadata: None,
        };
        ev.recompute_payload_sha256();
        ev
    }

    /// Bridges an external issue/CI signal from `#34` into an unverified thread
    /// notification while preserving source, sender, thread, and revision identity.
    pub fn from_external_signal(
        signal: &ExternalSignalEvent,
        thread_id: impl Into<String>,
        intent_id: impl Into<String>,
        sender: SenderIdentity,
    ) -> Self {
        let repo_id = if signal.repo.starts_with("repo:") {
            signal.repo.clone()
        } else {
            format!("repo:{}", signal.repo)
        };
        let mut scope = ThreadScope::new(thread_id, intent_id, repo_id);
        if let Some(ref sc) = signal.requested_scope {
            scope = scope.with_scope_paths(vec![sc.clone()]);
        }
        let mut ev = Self::new(
            signal.event_id.clone(),
            signal.observed_at.clone(),
            sender,
            scope,
            AuthorityProofClaim::unverified(SourceType::Unknown(signal.source.clone())),
            ThreadInputKind::Notification {
                category: format!("external_{}", signal.event_kind.as_str()),
                summary: format!("{}: {}", signal.external_uri, signal.title),
                harmless: true,
            },
        );
        ev.sequence = signal.sequence;
        ev.source_revision = signal.source_revision.clone();
        ev.recompute_payload_sha256();
        ev
    }

    /// Creates a local authenticated operator intent update (local terminal input path).
    #[allow(clippy::too_many_arguments)]
    pub fn from_local_operator_intent(
        input_id: impl Into<String>,
        thread_id: impl Into<String>,
        intent_id: impl Into<String>,
        repo_id: impl Into<String>,
        principal: impl Into<String>,
        session_ref: impl Into<String>,
        observed_at: impl Into<String>,
        summary: impl Into<String>,
        urgent: bool,
    ) -> Self {
        let principal_str = principal.into();
        let sender = SenderIdentity::direct(principal_str.clone(), "local_terminal");
        let scope = ThreadScope::new(thread_id, intent_id, repo_id);
        let proof = AuthorityProofClaim::local_operator_authorized(principal_str, session_ref);
        Self::new(
            input_id,
            observed_at,
            sender,
            scope,
            proof,
            ThreadInputKind::AuthorizedIntentUpdate {
                summary: sanitize_line(&redact_secrets(&summary.into())),
                urgent,
                interrupts_thread: urgent,
            },
        )
    }

    pub fn with_sequence(mut self, seq: u64) -> Self {
        self.sequence = Some(seq);
        self.recompute_payload_sha256();
        self
    }

    pub fn with_freshness(mut self, freshness: SourceFreshness) -> Self {
        self.freshness = freshness;
        self.recompute_payload_sha256();
        self
    }

    pub fn with_source_revision(mut self, rev: impl Into<String>) -> Self {
        let clean = sanitize_line(&rev.into());
        self.source_revision = if clean.is_empty() { None } else { Some(clean) };
        self.recompute_payload_sha256();
        self
    }

    pub fn with_supersedes(mut self, prev_input_id: impl Into<String>) -> Self {
        let clean = sanitize_line(&prev_input_id.into());
        self.supersedes_input_id = if clean.is_empty() { None } else { Some(clean) };
        self.recompute_payload_sha256();
        self
    }

    pub fn with_cancelled(mut self, cancelled: bool) -> Self {
        self.cancelled = cancelled;
        self.recompute_payload_sha256();
        self
    }

    pub fn with_raw_metadata(mut self, metadata: Value) -> Self {
        self.raw_metadata = Some(metadata);
        self.recompute_payload_sha256();
        self
    }

    pub fn compute_payload_sha256(&self) -> String {
        let kind_json = serde_json::to_string(&self.kind).unwrap_or_default();
        let canonical = format!(
            "thread.v1|id={}|thread={}|intent={}|repo={}|sender={}|origin={}|relay={}|alias={}|rev={}|supersedes={}|cancelled={}|kind={}",
            self.input_id,
            self.scope.thread_id,
            self.scope.intent_id,
            self.scope.repo_id,
            self.sender.sender_id,
            self.sender.origin_source,
            self.sender.relayed_by.as_deref().unwrap_or(""),
            self.sender.display_alias.as_deref().unwrap_or(""),
            self.source_revision.as_deref().unwrap_or(""),
            self.supersedes_input_id.as_deref().unwrap_or(""),
            self.cancelled,
            kind_json,
        );
        sha256_hex(canonical.as_bytes())
    }

    pub fn recompute_payload_sha256(&mut self) {
        self.payload_sha256 = self.compute_payload_sha256();
    }
}

/// Bounded coalescing and anti-starvation policy (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescingPolicy {
    /// Bounded coalescing window in seconds (clamped 1..=300).
    pub window_seconds: u64,
    /// Hard cap on repeated notifications coalesced into a single bucket (clamped 1..=64).
    /// Once reached, a new visible bucket opens so suppression is never unbounded.
    pub max_coalesced_per_bucket: usize,
    /// Maximum age in seconds before deferred/unread/uncertain events are promoted to visible attention.
    pub max_deferred_age_seconds: u64,
    /// Maximum deferred items retained before oldest unread/uncertain items are promoted.
    pub max_deferred_queue: usize,
}

impl Default for CoalescingPolicy {
    fn default() -> Self {
        Self {
            window_seconds: 30,
            max_coalesced_per_bucket: 8,
            max_deferred_age_seconds: 120,
            max_deferred_queue: 16,
        }
    }
}

impl CoalescingPolicy {
    pub fn bounded(mut self) -> Self {
        self.window_seconds = self.window_seconds.clamp(1, 300);
        self.max_coalesced_per_bucket = self.max_coalesced_per_bucket.clamp(1, 64);
        self.max_deferred_age_seconds = self.max_deferred_age_seconds.clamp(1, 3600);
        self.max_deferred_queue = self.max_deferred_queue.clamp(1, 128);
        self
    }
}

/// Lifecycle state of an isolated conversation/task thread (#35).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ThreadLifecycleStatus {
    #[default]
    Active,
    InterruptedByIntentChange {
        by_input_id: String,
        by_sender: String,
        reason: String,
    },
    VerifiedComplete {
        receipt_id: String,
        candidate_sha: String,
    },
}

/// Coalesced notification bucket preserving sender, origin, relay, alias, and
/// bounded coalescing counts (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescedNotificationBucket {
    pub bucket_id: String,
    pub thread_id: String,
    pub intent_id: String,
    pub repo_id: String,
    pub sender_id: String,
    pub origin_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayed_by: Option<String>,
    pub category: String,
    pub summary: String,
    pub coalesced_count: usize,
    pub input_ids: Vec<String>,
    pub first_observed_at: String,
    pub last_observed_at: String,
    pub authority: SenderAuthorityDecision,
    pub unread: bool,
    pub suppressed_overflow_split: bool,
}

impl CoalescedNotificationBucket {
    pub fn text_badge(&self) -> String {
        if self.coalesced_count > 1 {
            format!("[COALESCED:x{}]", self.coalesced_count)
        } else {
            self.authority.text_badge().to_string()
        }
    }
}

/// Explicit reason an event is held in deferred/uncertain visibility instead of
/// mutating active work (#35).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeferredUncertainReason {
    StaleSource,
    DelayedOutOfOrder,
    UnverifiedUrgentAttempt,
    UnverifiedCompletionClaim,
    ScopeConflict,
    PayloadConflict,
    RawTranscriptBlocked,
    SupersededBeforeArrival,
    CancelledBeforeOrAfterArrival,
    UnreadDeferred,
}

impl DeferredUncertainReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StaleSource => "stale_source",
            Self::DelayedOutOfOrder => "delayed_out_of_order",
            Self::UnverifiedUrgentAttempt => "unverified_urgent_attempt",
            Self::UnverifiedCompletionClaim => "unverified_completion_claim",
            Self::ScopeConflict => "scope_conflict",
            Self::PayloadConflict => "payload_conflict",
            Self::RawTranscriptBlocked => "raw_transcript_blocked",
            Self::SupersededBeforeArrival => "superseded_before_arrival",
            Self::CancelledBeforeOrAfterArrival => "cancelled_before_or_after_arrival",
            Self::UnreadDeferred => "unread_deferred",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::StaleSource => "[STALE:SRC]",
            Self::DelayedOutOfOrder => "[DELAYED]",
            Self::UnverifiedUrgentAttempt => "[UNVER:URGENT]",
            Self::UnverifiedCompletionClaim => "[UNVER:DONE]",
            Self::ScopeConflict => "[SCOPE:CONFLICT]",
            Self::PayloadConflict => "[PAYLOAD:CONFLICT]",
            Self::RawTranscriptBlocked => "[NO:TRANSCRIPT]",
            Self::SupersededBeforeArrival => "[SUPERSEDED]",
            Self::CancelledBeforeOrAfterArrival => "[CANCELLED]",
            Self::UnreadDeferred => "[DEFERRED]",
        }
    }
}

/// Explicitly preserved deferred, unread, or uncertain thread event preventing
/// silent loss or starvation (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredOrUncertainRecord {
    pub input_id: String,
    pub thread_id: String,
    pub intent_id: String,
    pub sender_id: String,
    pub origin_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayed_by: Option<String>,
    pub reason: DeferredUncertainReason,
    pub detail: String,
    pub observed_at: String,
    pub unread: bool,
    pub uncertain: bool,
    pub starvation_promoted: bool,
}

/// Stable per-input reconciliation record preserving identity, supersession,
/// cancellation, and non-overclaim flags (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadInputRecord {
    pub input_id: String,
    pub payload_sha256: String,
    pub sender: SenderIdentity,
    pub scope: ThreadScope,
    pub observed_at: String,
    pub authority: SenderAuthorityDecision,
    pub summary: String,
    pub delivery_count: usize,
    pub superseded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_input_id: Option<String>,
    pub cancelled: bool,
    pub delayed: bool,
    pub stale_source: bool,
    pub commissioned_work: bool,
    pub verified_completion: bool,
    pub grants_readiness: bool,
    /// Routine authorized work remains agent-directed without mandatory human supervision.
    pub requires_human_approval: bool,
}

/// Isolated state of a single conversation/task thread (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadState {
    pub thread_id: String,
    pub intent_id: String,
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<String>,
    pub lifecycle: ThreadLifecycleStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_intent_input_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_intent_summary: Option<String>,
    pub inputs: BTreeMap<String, ThreadInputRecord>,
    pub notifications: Vec<CoalescedNotificationBucket>,
    pub deferred_and_uncertain: Vec<DeferredOrUncertainRecord>,
    pub interruptions_count: usize,
    pub raw_transcript_broadcast_count: usize,
    pub unsolicited_work_count: usize,
    pub requires_human_approval: bool,
}

impl ThreadState {
    fn new(scope: &ThreadScope) -> Self {
        Self {
            thread_id: scope.thread_id.clone(),
            intent_id: scope.intent_id.clone(),
            repo_id: scope.repo_id.clone(),
            task_id: scope.task_id.clone(),
            current_revision: None,
            lifecycle: ThreadLifecycleStatus::Active,
            active_intent_input_id: None,
            active_intent_summary: None,
            inputs: BTreeMap::new(),
            notifications: Vec::new(),
            deferred_and_uncertain: Vec::new(),
            interruptions_count: 0,
            raw_transcript_broadcast_count: 0,
            unsolicited_work_count: 0,
            requires_human_approval: false,
        }
    }
}

/// Explicit outcome returned by `ThreadReconciler::ingest` (#35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ThreadReconcileOutcome {
    CoalescedNotification {
        thread_id: String,
        bucket_id: String,
        coalesced_count: usize,
        overflow_split: bool,
    },
    AcceptedAuthorizedIntent {
        thread_id: String,
        input_id: String,
        interrupted_target: bool,
        requires_human_approval: bool,
    },
    VerifiedOutcomeAccepted {
        thread_id: String,
        receipt_id: String,
    },
    CancelledInput {
        thread_id: String,
        target_input_id: String,
    },
    DuplicateIgnored {
        thread_id: String,
        input_id: String,
        delivery_count: usize,
    },
    DeferredOrRejected {
        thread_id: String,
        input_id: String,
        reason: DeferredUncertainReason,
        detail: String,
    },
}

/// Compact summary of thread attention across independent tasks without fabricated
/// priority scores (#35).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ThreadAttentionSummary {
    pub schema_version: String,
    pub thread_count: usize,
    pub visible_notification_count: usize,
    pub unread_count: usize,
    pub deferred_count: usize,
    pub uncertain_count: usize,
    pub starvation_promoted_count: usize,
    pub interrupted_thread_count: usize,
    pub verified_complete_thread_count: usize,
    pub raw_transcript_broadcast_count: usize,
    pub unsolicited_work_count: usize,
}

/// Deterministic foreground reconciler managing independent sender identities,
/// thread scope isolation, bounded notification coalescing, targeted authenticated
/// interruption, and out-of-order/duplicate/delayed/cancelled/stale reconciliation (#35).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadReconciler {
    pub expected_repo: String,
    pub allowed_principals: BTreeSet<String>,
    pub policy: CoalescingPolicy,
    pub threads: BTreeMap<String, ThreadState>,
    cancelled_input_ids: BTreeSet<String>,
    superseded_by_map: BTreeMap<String, String>,
    seen_payload_hashes: BTreeMap<String, String>,
    latest_ts_by_thread: BTreeMap<String, String>,
    next_bucket_seq: u64,
}

impl ThreadReconciler {
    pub fn new(expected_repo: impl Into<String>, policy: CoalescingPolicy) -> Self {
        Self {
            expected_repo: sanitize_line(&expected_repo.into()),
            allowed_principals: BTreeSet::new(),
            policy: policy.bounded(),
            threads: BTreeMap::new(),
            cancelled_input_ids: BTreeSet::new(),
            superseded_by_map: BTreeMap::new(),
            seen_payload_hashes: BTreeMap::new(),
            latest_ts_by_thread: BTreeMap::new(),
            next_bucket_seq: 1,
        }
    }

    pub fn allow_principal(mut self, principal: impl Into<String>) -> Self {
        let clean = sanitize_line(&principal.into());
        if !clean.is_empty() {
            self.allowed_principals.insert(clean);
        }
        self
    }

    pub fn register_thread_scope(
        &mut self,
        scope: ThreadScope,
        current_revision: Option<String>,
    ) -> &mut ThreadState {
        let entry = self
            .threads
            .entry(scope.thread_id.clone())
            .or_insert_with(|| ThreadState::new(&scope));
        if entry.task_id.is_none() {
            entry.task_id = scope.task_id;
        }
        if let Some(rev) = current_revision {
            entry.current_revision = Some(rev);
        }
        entry
    }

    pub fn thread(&self, thread_id: &str) -> Option<&ThreadState> {
        self.threads.get(thread_id)
    }

    pub fn to_json_snapshot(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json_snapshot(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }

    /// Reconciles a single `ThreadInputEvent` deterministically while enforcing all
    /// identity, authority, scope-isolation, coalescing, supersession, cancellation,
    /// staleness, and anti-transcript-broadcast invariants (#35).
    pub fn ingest(&mut self, event: ThreadInputEvent) -> ThreadReconcileOutcome {
        let thread_id = event.scope.thread_id.clone();
        let input_id = event.input_id.clone();
        let payload_sha = if event.payload_sha256.trim().is_empty() {
            event.compute_payload_sha256()
        } else {
            event.payload_sha256.clone()
        };

        // 1. Block raw transcript broadcasts or embedded secret material fail-closed.
        if let Some(ref meta) = event.raw_metadata
            && contains_forbidden_transcript_key(meta)
        {
            let detail = "Blocked raw transcript broadcast payload; only bounded summaries/references are allowed".to_string();
            self.record_deferred(
                &event,
                DeferredUncertainReason::RawTranscriptBlocked,
                detail.clone(),
                true,
            );
            return ThreadReconcileOutcome::DeferredOrRejected {
                thread_id,
                input_id,
                reason: DeferredUncertainReason::RawTranscriptBlocked,
                detail,
            };
        }
        if contains_sensitive_material(&event.scope.thread_id)
            || contains_sensitive_material(&event.scope.intent_id)
        {
            let detail =
                "Blocked sensitive material in thread scope identifier without mutating thread"
                    .to_string();
            self.record_deferred(
                &event,
                DeferredUncertainReason::RawTranscriptBlocked,
                detail.clone(),
                true,
            );
            return ThreadReconcileOutcome::DeferredOrRejected {
                thread_id,
                input_id,
                reason: DeferredUncertainReason::RawTranscriptBlocked,
                detail,
            };
        }

        // 2. Enforce repository and thread-to-intent scope isolation fail-closed.
        if !repo_ids_match(&self.expected_repo, &event.scope.repo_id) {
            let detail = format!(
                "Conflicting repository scope: expected '{}', got '{}'",
                self.expected_repo, event.scope.repo_id
            );
            self.record_deferred(
                &event,
                DeferredUncertainReason::ScopeConflict,
                detail.clone(),
                true,
            );
            return ThreadReconcileOutcome::DeferredOrRejected {
                thread_id,
                input_id,
                reason: DeferredUncertainReason::ScopeConflict,
                detail,
            };
        }
        if let Some(existing_thread) = self.threads.get(&thread_id)
            && (existing_thread.intent_id != event.scope.intent_id
                || !repo_ids_match(&existing_thread.repo_id, &event.scope.repo_id))
        {
            let detail = format!(
                "Conflicting thread scope for '{}': bound to intent '{}' ({}), rejected event targeting '{}' ({})",
                thread_id,
                existing_thread.intent_id,
                existing_thread.repo_id,
                event.scope.intent_id,
                event.scope.repo_id
            );
            self.record_deferred_on_existing(
                &thread_id,
                &event,
                DeferredUncertainReason::ScopeConflict,
                detail.clone(),
                true,
            );
            return ThreadReconcileOutcome::DeferredOrRejected {
                thread_id,
                input_id,
                reason: DeferredUncertainReason::ScopeConflict,
                detail,
            };
        }

        // Ensure thread exists for valid matching scope.
        if !self.threads.contains_key(&thread_id) {
            let mut st = ThreadState::new(&event.scope);
            st.current_revision = event.source_revision.clone();
            self.threads.insert(thread_id.clone(), st);
        }

        // 3. Duplicate / changed payload conflict under stable input_id.
        if let Some(prev_sha) = self.seen_payload_hashes.get(&input_id) {
            if prev_sha != &payload_sha {
                let detail = format!(
                    "Payload changed under stable input_id '{input_id}' (previous={prev_sha}, current={payload_sha})"
                );
                self.record_deferred_on_existing(
                    &thread_id,
                    &event,
                    DeferredUncertainReason::PayloadConflict,
                    detail.clone(),
                    true,
                );
                return ThreadReconcileOutcome::DeferredOrRejected {
                    thread_id,
                    input_id,
                    reason: DeferredUncertainReason::PayloadConflict,
                    detail,
                };
            }
            if let Some(thread) = self.threads.get_mut(&thread_id)
                && let Some(rec) = thread.inputs.get_mut(&input_id)
            {
                rec.delivery_count = rec.delivery_count.saturating_add(1);
                let count = rec.delivery_count;
                return ThreadReconcileOutcome::DuplicateIgnored {
                    thread_id,
                    input_id,
                    delivery_count: count,
                };
            }
            return ThreadReconcileOutcome::DuplicateIgnored {
                thread_id,
                input_id,
                delivery_count: 2,
            };
        }

        let authority = evaluate_sender_authority(
            &event.sender,
            &event.scope,
            &event.authority_proof,
            &self.expected_repo,
            &self.allowed_principals,
        );

        // 4. Handle explicit CancelInput events (order-independent!).
        if let ThreadInputKind::CancelInput {
            ref target_input_id,
            ref reason,
        } = event.kind
        {
            let target = target_input_id.clone();
            let clean_reason = sanitize_line(&redact_secrets(reason));
            // Only an authorized sender or the original sender of an unverified input may cancel it.
            let sender_owns_unverified = self
                .threads
                .get(&thread_id)
                .and_then(|t| t.inputs.get(&target))
                .is_some_and(|rec| {
                    !rec.authority.is_authorized() && rec.sender.sender_id == event.sender.sender_id
                });
            if !authority.is_authorized() && !sender_owns_unverified {
                let detail = format!(
                    "Unverified sender '{}' cannot cancel input '{target}'",
                    event.sender.sender_id
                );
                self.record_deferred_on_existing(
                    &thread_id,
                    &event,
                    DeferredUncertainReason::UnverifiedUrgentAttempt,
                    detail.clone(),
                    true,
                );
                return ThreadReconcileOutcome::DeferredOrRejected {
                    thread_id,
                    input_id,
                    reason: DeferredUncertainReason::UnverifiedUrgentAttempt,
                    detail,
                };
            }
            self.seen_payload_hashes
                .insert(input_id.clone(), payload_sha);
            self.cancelled_input_ids.insert(target.clone());
            if let Some(thread) = self.threads.get_mut(&thread_id) {
                if let Some(rec) = thread.inputs.get_mut(&target) {
                    rec.cancelled = true;
                }
                thread
                    .deferred_and_uncertain
                    .push(DeferredOrUncertainRecord {
                        input_id: target.clone(),
                        thread_id: thread_id.clone(),
                        intent_id: thread.intent_id.clone(),
                        sender_id: event.sender.sender_id.clone(),
                        origin_source: event.sender.origin_source.clone(),
                        display_alias: event.sender.display_alias.clone(),
                        relayed_by: event.sender.relayed_by.clone(),
                        reason: DeferredUncertainReason::CancelledBeforeOrAfterArrival,
                        detail: format!("Cancelled input '{target}': {clean_reason}"),
                        observed_at: event.observed_at.clone(),
                        unread: true,
                        uncertain: false,
                        starvation_promoted: false,
                    });
            }
            return ThreadReconcileOutcome::CancelledInput {
                thread_id,
                target_input_id: target,
            };
        }

        // 5. Record stable payload hash now that structural/scope checks passed.
        self.seen_payload_hashes
            .insert(input_id.clone(), payload_sha.clone());

        // Check if this input was already cancelled (in-order or out-of-order) or flagged cancelled.
        let already_cancelled = event.cancelled || self.cancelled_input_ids.contains(&input_id);
        if already_cancelled {
            self.cancelled_input_ids.insert(input_id.clone());
            let rec = build_input_record(
                &event,
                payload_sha,
                authority,
                "Cancelled input preserved without execution".to_string(),
                false,
                None,
                true,
                false,
                false,
                false,
                false,
            );
            if let Some(thread) = self.threads.get_mut(&thread_id) {
                thread.inputs.insert(input_id.clone(), rec);
            }
            let detail = format!("Input '{input_id}' is cancelled and will not apply");
            self.record_deferred_on_existing(
                &thread_id,
                &event,
                DeferredUncertainReason::CancelledBeforeOrAfterArrival,
                detail.clone(),
                false,
            );
            return ThreadReconcileOutcome::DeferredOrRejected {
                thread_id,
                input_id,
                reason: DeferredUncertainReason::CancelledBeforeOrAfterArrival,
                detail,
            };
        }

        // 6. Check stale or unavailable source (never interrupts or overwrites fresher state).
        let rev_stale = matches!(event.kind, ThreadInputKind::AuthorizedIntentUpdate { .. })
            && self
                .threads
                .get(&thread_id)
                .and_then(|t| t.current_revision.as_deref())
                .zip(event.source_revision.as_deref())
                .is_some_and(|(cur, ev_rev)| {
                    !cur.is_empty()
                        && !ev_rev.is_empty()
                        && cur != ev_rev
                        && event.supersedes_input_id.is_none()
                });
        if matches!(
            event.freshness,
            SourceFreshness::Stale { .. } | SourceFreshness::Unavailable { .. }
        ) || rev_stale
        {
            let detail = if rev_stale {
                format!(
                    "Stale source revision '{}' does not match current thread revision",
                    event.source_revision.as_deref().unwrap_or("-")
                )
            } else {
                format!("Stale or unavailable source ({})", event.freshness.label())
            };
            let rec = build_input_record(
                &event,
                payload_sha,
                authority,
                detail.clone(),
                false,
                None,
                false,
                false,
                true,
                false,
                false,
            );
            if let Some(thread) = self.threads.get_mut(&thread_id) {
                thread.inputs.insert(input_id.clone(), rec);
            }
            self.record_deferred_on_existing(
                &thread_id,
                &event,
                DeferredUncertainReason::StaleSource,
                detail.clone(),
                true,
            );
            return ThreadReconcileOutcome::DeferredOrRejected {
                thread_id,
                input_id,
                reason: DeferredUncertainReason::StaleSource,
                detail,
            };
        }

        // 7. Reconcile supersession order-independently (forward or reverse arrival!).
        if let Some(ref supersedes_id) = event.supersedes_input_id
            && supersedes_id != &input_id
        {
            self.superseded_by_map
                .insert(supersedes_id.clone(), input_id.clone());
            if let Some(thread) = self.threads.get_mut(&thread_id)
                && let Some(prev) = thread.inputs.get_mut(supersedes_id)
            {
                prev.superseded = true;
                prev.superseded_by = Some(input_id.clone());
            }
        }
        if let Some(newer_id) = self.superseded_by_map.get(&input_id).cloned() {
            let rec = build_input_record(
                &event,
                payload_sha,
                authority,
                format!("Superseded prior to arrival by {newer_id}"),
                true,
                Some(newer_id.clone()),
                false,
                true,
                false,
                false,
                false,
            );
            if let Some(thread) = self.threads.get_mut(&thread_id) {
                thread.inputs.insert(input_id.clone(), rec);
            }
            let detail = format!(
                "Reordered input '{input_id}' already superseded by '{newer_id}'; active thread state preserved"
            );
            self.record_deferred_on_existing(
                &thread_id,
                &event,
                DeferredUncertainReason::SupersededBeforeArrival,
                detail.clone(),
                false,
            );
            return ThreadReconcileOutcome::DeferredOrRejected {
                thread_id,
                input_id,
                reason: DeferredUncertainReason::SupersededBeforeArrival,
                detail,
            };
        }

        // 8. Detect delayed / out-of-order timestamp arrival relative to thread watermark.
        let delayed = self
            .latest_ts_by_thread
            .get(&thread_id)
            .and_then(|latest| {
                let latest_s = parse_iso8601_unix_seconds(latest)?;
                let cur_s = parse_iso8601_unix_seconds(&event.observed_at)?;
                Some(cur_s < latest_s)
            })
            .unwrap_or(false);
        if !delayed && timestamp_is_plausible(&event.observed_at) {
            self.latest_ts_by_thread
                .insert(thread_id.clone(), event.observed_at.clone());
        }

        // 9. Dispatch by input kind while enforcing strict separation between
        //    unverified notifications, authorized intent, and verified outcomes.
        match &event.kind {
            ThreadInputKind::Notification {
                category,
                summary,
                harmless,
            } => {
                let clean_summary = sanitize_line(&redact_secrets(summary));
                let clean_cat = sanitize_line(category);
                let rec = build_input_record(
                    &event,
                    payload_sha,
                    authority.clone(),
                    clean_summary.clone(),
                    false,
                    None,
                    false,
                    delayed,
                    false,
                    false,
                    false,
                );
                if let Some(thread) = self.threads.get_mut(&thread_id) {
                    thread.inputs.insert(input_id.clone(), rec);
                }
                if delayed {
                    let detail = format!(
                        "Delayed notification '{input_id}' ({clean_cat}) preserved in audit without interrupting newer state"
                    );
                    self.record_deferred_on_existing(
                        &thread_id,
                        &event,
                        DeferredUncertainReason::DelayedOutOfOrder,
                        detail.clone(),
                        false,
                    );
                    return ThreadReconcileOutcome::DeferredOrRejected {
                        thread_id,
                        input_id,
                        reason: DeferredUncertainReason::DelayedOutOfOrder,
                        detail,
                    };
                }
                let (bucket_id, count, overflow_split) = self.coalesce_or_push_notification(
                    &thread_id,
                    &event,
                    &clean_cat,
                    &clean_summary,
                    *harmless,
                    authority,
                );
                ThreadReconcileOutcome::CoalescedNotification {
                    thread_id,
                    bucket_id,
                    coalesced_count: count,
                    overflow_split,
                }
            }
            ThreadInputKind::AuthorizedIntentUpdate {
                summary,
                urgent,
                interrupts_thread,
            } => {
                let clean_summary = sanitize_line(&redact_secrets(summary));
                if !authority.is_authorized() {
                    let reason_text = match &authority {
                        SenderAuthorityDecision::UnverifiedNotification { reason } => {
                            reason.clone()
                        }
                        SenderAuthorityDecision::AuthorizedIntent { .. } => String::new(),
                    };
                    let rec = build_input_record(
                        &event,
                        payload_sha,
                        authority,
                        clean_summary,
                        false,
                        None,
                        false,
                        delayed,
                        false,
                        false,
                        false,
                    );
                    if let Some(thread) = self.threads.get_mut(&thread_id) {
                        thread.inputs.insert(input_id.clone(), rec);
                    }
                    let detail = format!(
                        "Unverified intent update rejected without interrupting or commissioning work: {reason_text}"
                    );
                    self.record_deferred_on_existing(
                        &thread_id,
                        &event,
                        DeferredUncertainReason::UnverifiedUrgentAttempt,
                        detail.clone(),
                        true,
                    );
                    return ThreadReconcileOutcome::DeferredOrRejected {
                        thread_id,
                        input_id,
                        reason: DeferredUncertainReason::UnverifiedUrgentAttempt,
                        detail,
                    };
                }

                if delayed && event.supersedes_input_id.is_none() {
                    let rec = build_input_record(
                        &event,
                        payload_sha,
                        authority,
                        clean_summary,
                        false,
                        None,
                        false,
                        true,
                        false,
                        false,
                        false,
                    );
                    if let Some(thread) = self.threads.get_mut(&thread_id) {
                        thread.inputs.insert(input_id.clone(), rec);
                    }
                    let detail = format!(
                        "Delayed intent update '{input_id}' older than thread watermark preserved without reverting active intent"
                    );
                    self.record_deferred_on_existing(
                        &thread_id,
                        &event,
                        DeferredUncertainReason::DelayedOutOfOrder,
                        detail.clone(),
                        true,
                    );
                    return ThreadReconcileOutcome::DeferredOrRejected {
                        thread_id,
                        input_id,
                        reason: DeferredUncertainReason::DelayedOutOfOrder,
                        detail,
                    };
                }

                let should_interrupt = *urgent && *interrupts_thread;
                let rec = build_input_record(
                    &event,
                    payload_sha,
                    authority,
                    clean_summary.clone(),
                    false,
                    None,
                    false,
                    delayed,
                    false,
                    true,
                    false,
                );
                if let Some(thread) = self.threads.get_mut(&thread_id) {
                    if let Some(prev_active) = thread.active_intent_input_id.clone()
                        && prev_active != input_id
                        && let Some(prev_rec) = thread.inputs.get_mut(&prev_active)
                    {
                        prev_rec.superseded = true;
                        prev_rec.superseded_by = Some(input_id.clone());
                    }
                    thread.inputs.insert(input_id.clone(), rec);
                    thread.active_intent_input_id = Some(input_id.clone());
                    thread.active_intent_summary = Some(clean_summary.clone());
                    if let Some(ref rev) = event.source_revision {
                        thread.current_revision = Some(rev.clone());
                    }
                    if should_interrupt {
                        thread.lifecycle = ThreadLifecycleStatus::InterruptedByIntentChange {
                            by_input_id: input_id.clone(),
                            by_sender: event.sender.sender_id.clone(),
                            reason: clean_summary,
                        };
                        thread.interruptions_count = thread.interruptions_count.saturating_add(1);
                    }
                }
                ThreadReconcileOutcome::AcceptedAuthorizedIntent {
                    thread_id,
                    input_id,
                    interrupted_target: should_interrupt,
                    requires_human_approval: false,
                }
            }
            ThreadInputKind::VerifiedOutcome {
                receipt_id,
                candidate_sha,
                verified,
                publication_ready,
            } => {
                let is_canonical_verified = event.authority_proof.authority_source
                    == SourceType::Decapod
                    && *verified
                    && *publication_ready
                    && !receipt_id.trim().is_empty()
                    && !candidate_sha.trim().is_empty();
                if !is_canonical_verified {
                    let detail = format!(
                        "Unverified or non-Decapod completion claim '{}' rejected (source={}, verified={}, publication_ready={})",
                        receipt_id,
                        event.authority_proof.authority_source.label(),
                        verified,
                        publication_ready
                    );
                    let rec = build_input_record(
                        &event,
                        payload_sha,
                        authority,
                        detail.clone(),
                        false,
                        None,
                        false,
                        delayed,
                        false,
                        false,
                        false,
                    );
                    if let Some(thread) = self.threads.get_mut(&thread_id) {
                        thread.inputs.insert(input_id.clone(), rec);
                    }
                    self.record_deferred_on_existing(
                        &thread_id,
                        &event,
                        DeferredUncertainReason::UnverifiedCompletionClaim,
                        detail.clone(),
                        true,
                    );
                    return ThreadReconcileOutcome::DeferredOrRejected {
                        thread_id,
                        input_id,
                        reason: DeferredUncertainReason::UnverifiedCompletionClaim,
                        detail,
                    };
                }

                let rec = build_input_record(
                    &event,
                    payload_sha,
                    SenderAuthorityDecision::AuthorizedIntent {
                        principal: event.sender.sender_id.clone(),
                        authorization_ref: receipt_id.clone(),
                        verified_by: SourceType::Decapod,
                    },
                    format!("Verified Decapod outcome {receipt_id} @ {candidate_sha}"),
                    false,
                    None,
                    false,
                    delayed,
                    false,
                    false,
                    true,
                );
                if let Some(thread) = self.threads.get_mut(&thread_id) {
                    thread.inputs.insert(input_id.clone(), rec);
                    thread.lifecycle = ThreadLifecycleStatus::VerifiedComplete {
                        receipt_id: receipt_id.clone(),
                        candidate_sha: candidate_sha.clone(),
                    };
                    thread.current_revision = Some(candidate_sha.clone());
                }
                ThreadReconcileOutcome::VerifiedOutcomeAccepted {
                    thread_id,
                    receipt_id: receipt_id.clone(),
                }
            }
            ThreadInputKind::CancelInput { .. } => unreachable!("handled above"),
        }
    }

    /// Promotes aging or overflowed deferred/unread/uncertain events into visible
    /// notifications so deferred items can never starve (#35).
    pub fn promote_starving_deferred(&mut self, now_iso: &str) -> usize {
        let now_s = parse_iso8601_unix_seconds(now_iso);
        let mut promoted = 0usize;
        let max_age = self.policy.max_deferred_age_seconds as i64;
        let max_queue = self.policy.max_deferred_queue;

        let thread_ids: Vec<String> = self.threads.keys().cloned().collect();
        for tid in thread_ids {
            let mut to_surface = Vec::new();
            if let Some(thread) = self.threads.get_mut(&tid) {
                let total_unpromoted = thread
                    .deferred_and_uncertain
                    .iter()
                    .filter(|d| !d.starvation_promoted)
                    .count();
                let mut excess = total_unpromoted.saturating_sub(max_queue);
                for item in &mut thread.deferred_and_uncertain {
                    if item.starvation_promoted {
                        continue;
                    }
                    let aged_out = now_s
                        .zip(parse_iso8601_unix_seconds(&item.observed_at))
                        .is_some_and(|(n, o)| n.saturating_sub(o) >= max_age);
                    if aged_out || excess > 0 {
                        item.starvation_promoted = true;
                        item.unread = true;
                        promoted += 1;
                        excess = excess.saturating_sub(1);
                        to_surface.push(item.clone());
                    }
                }
            }
            for item in to_surface {
                let bucket_id = format!("notif-promoted-{:04}", self.next_bucket_seq);
                self.next_bucket_seq += 1;
                if let Some(thread) = self.threads.get_mut(&tid) {
                    thread.notifications.push(CoalescedNotificationBucket {
                        bucket_id,
                        thread_id: tid.clone(),
                        intent_id: item.intent_id.clone(),
                        repo_id: thread.repo_id.clone(),
                        sender_id: item.sender_id.clone(),
                        origin_source: item.origin_source.clone(),
                        display_alias: item.display_alias.clone(),
                        relayed_by: item.relayed_by.clone(),
                        category: format!("starvation_promoted:{}", item.reason.as_str()),
                        summary: format!(
                            "[STARVATION-PROMOTED] {} {}",
                            item.reason.text_badge(),
                            item.detail
                        ),
                        coalesced_count: 1,
                        input_ids: vec![item.input_id.clone()],
                        first_observed_at: item.observed_at.clone(),
                        last_observed_at: now_iso.to_string(),
                        authority: SenderAuthorityDecision::UnverifiedNotification {
                            reason: format!(
                                "surfaced deferred/uncertain: {}",
                                item.reason.as_str()
                            ),
                        },
                        unread: true,
                        suppressed_overflow_split: false,
                    });
                }
            }
        }
        promoted
    }

    /// Computes exact non-fabricated attention summary counts across all threads (#35).
    pub fn attention_summary(&self) -> ThreadAttentionSummary {
        let mut summary = ThreadAttentionSummary {
            schema_version: THREAD_INTERACTION_SCHEMA_V1.to_string(),
            thread_count: self.threads.len(),
            ..ThreadAttentionSummary::default()
        };
        for thread in self.threads.values() {
            summary.visible_notification_count += thread.notifications.len();
            summary.unread_count += thread.notifications.iter().filter(|n| n.unread).count();
            summary.unread_count += thread
                .deferred_and_uncertain
                .iter()
                .filter(|d| d.unread && !d.starvation_promoted)
                .count();
            summary.deferred_count += thread.deferred_and_uncertain.len();
            summary.uncertain_count += thread
                .deferred_and_uncertain
                .iter()
                .filter(|d| d.uncertain)
                .count();
            summary.starvation_promoted_count += thread
                .deferred_and_uncertain
                .iter()
                .filter(|d| d.starvation_promoted)
                .count();
            if matches!(
                thread.lifecycle,
                ThreadLifecycleStatus::InterruptedByIntentChange { .. }
            ) {
                summary.interrupted_thread_count += 1;
            }
            if matches!(
                thread.lifecycle,
                ThreadLifecycleStatus::VerifiedComplete { .. }
            ) {
                summary.verified_complete_thread_count += 1;
            }
            summary.raw_transcript_broadcast_count += thread.raw_transcript_broadcast_count;
            summary.unsolicited_work_count += thread.unsolicited_work_count;
        }
        summary
    }

    /// Projects reconciled thread inputs, coalesced notifications, and deferred/uncertain
    /// records into transport-neutral `SourceEvent`s consumable by Amnion's existing
    /// `Reducer`, `AttentionInbox`, and monochrome TUI (#35).
    pub fn to_source_events(&self) -> Vec<SourceEvent> {
        let mut events = Vec::new();
        for thread in self.threads.values() {
            for rec in thread.inputs.values() {
                events.push(
                    SourceEvent::new(
                        format!("thread:turn:{}:{}", thread.thread_id, rec.input_id),
                        "human.message",
                        rec.observed_at.clone(),
                        match &rec.authority {
                            SenderAuthorityDecision::AuthorizedIntent { verified_by, .. } => {
                                verified_by.clone()
                            }
                            SenderAuthorityDecision::UnverifiedNotification { .. } => {
                                SourceType::Unknown(rec.sender.origin_source.clone())
                            }
                        },
                        thread.intent_id.clone(),
                    )
                    .with_repo_id(thread.repo_id.clone())
                    .with_payload(json!({
                        "turn_id": rec.input_id,
                        "content": rec.summary,
                        "thread_id": thread.thread_id,
                        "sender_id": rec.sender.sender_id,
                        "origin_source": rec.sender.origin_source,
                        "display_alias": rec.sender.display_alias,
                        "relayed_by": rec.sender.relayed_by,
                        "verified_intent": rec.authority.is_authorized(),
                        "input_id": rec.input_id,
                        "supersedes_input_id": rec.supersedes_input_id,
                        "superseded_by": rec.superseded_by,
                    })),
                );
            }
            for bucket in &thread.notifications {
                events.push(
                    SourceEvent::new(
                        format!("thread:notif:{}", bucket.bucket_id),
                        "thread.notification",
                        bucket.last_observed_at.clone(),
                        SourceType::Unknown(bucket.origin_source.clone()),
                        thread.intent_id.clone(),
                    )
                    .with_repo_id(thread.repo_id.clone())
                    .with_payload(serde_json::to_value(bucket).unwrap_or_else(|_| json!({}))),
                );
            }
            for def in &thread.deferred_and_uncertain {
                events.push(
                    SourceEvent::new(
                        format!(
                            "thread:deferred:{}:{}:{}",
                            thread.thread_id,
                            def.input_id,
                            def.reason.as_str()
                        ),
                        "thread.deferred.observed",
                        def.observed_at.clone(),
                        SourceType::Unknown(def.origin_source.clone()),
                        thread.intent_id.clone(),
                    )
                    .with_repo_id(thread.repo_id.clone())
                    .with_payload(serde_json::to_value(def).unwrap_or_else(|_| json!({}))),
                );
            }
        }
        events
    }

    fn coalesce_or_push_notification(
        &mut self,
        thread_id: &str,
        event: &ThreadInputEvent,
        category: &str,
        summary: &str,
        harmless: bool,
        authority: SenderAuthorityDecision,
    ) -> (String, usize, bool) {
        let window_secs = self.policy.window_seconds as i64;
        let max_per_bucket = self.policy.max_coalesced_per_bucket;
        let mut overflow_split = false;

        if harmless
            && let Some(thread) = self.threads.get_mut(thread_id)
            && let Some(last) = thread.notifications.last_mut()
            && last.sender_id == event.sender.sender_id
            && last.origin_source == event.sender.origin_source
            && last.category == category
            && last.authority.is_authorized() == authority.is_authorized()
        {
            let within_window = parse_iso8601_unix_seconds(&last.first_observed_at)
                .zip(parse_iso8601_unix_seconds(&event.observed_at))
                .is_some_and(|(first, cur)| cur >= first && (cur - first) <= window_secs);
            if within_window {
                if last.coalesced_count < max_per_bucket {
                    last.coalesced_count += 1;
                    last.last_observed_at = event.observed_at.clone();
                    if !last.input_ids.contains(&event.input_id) {
                        last.input_ids.push(event.input_id.clone());
                    }
                    return (last.bucket_id.clone(), last.coalesced_count, false);
                }
                overflow_split = true;
            }
        }

        let bucket_id = format!("notif-{:04}", self.next_bucket_seq);
        self.next_bucket_seq += 1;
        if let Some(thread) = self.threads.get_mut(thread_id) {
            thread.notifications.push(CoalescedNotificationBucket {
                bucket_id: bucket_id.clone(),
                thread_id: thread_id.to_string(),
                intent_id: thread.intent_id.clone(),
                repo_id: thread.repo_id.clone(),
                sender_id: event.sender.sender_id.clone(),
                origin_source: event.sender.origin_source.clone(),
                display_alias: event.sender.display_alias.clone(),
                relayed_by: event.sender.relayed_by.clone(),
                category: category.to_string(),
                summary: summary.to_string(),
                coalesced_count: 1,
                input_ids: vec![event.input_id.clone()],
                first_observed_at: event.observed_at.clone(),
                last_observed_at: event.observed_at.clone(),
                authority,
                unread: true,
                suppressed_overflow_split: overflow_split,
            });
        }
        (bucket_id, 1, overflow_split)
    }

    fn record_deferred(
        &mut self,
        event: &ThreadInputEvent,
        reason: DeferredUncertainReason,
        detail: String,
        uncertain: bool,
    ) {
        let tid = event.scope.thread_id.clone();
        if !self.threads.contains_key(&tid) {
            self.threads
                .insert(tid.clone(), ThreadState::new(&event.scope));
        }
        self.record_deferred_on_existing(&tid, event, reason, detail, uncertain);
    }

    fn record_deferred_on_existing(
        &mut self,
        thread_id: &str,
        event: &ThreadInputEvent,
        reason: DeferredUncertainReason,
        detail: String,
        uncertain: bool,
    ) {
        if let Some(thread) = self.threads.get_mut(thread_id) {
            thread
                .deferred_and_uncertain
                .push(DeferredOrUncertainRecord {
                    input_id: event.input_id.clone(),
                    thread_id: thread_id.to_string(),
                    intent_id: thread.intent_id.clone(),
                    sender_id: event.sender.sender_id.clone(),
                    origin_source: event.sender.origin_source.clone(),
                    display_alias: event.sender.display_alias.clone(),
                    relayed_by: event.sender.relayed_by.clone(),
                    reason,
                    detail,
                    observed_at: event.observed_at.clone(),
                    unread: true,
                    uncertain,
                    starvation_promoted: false,
                });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_input_record(
    event: &ThreadInputEvent,
    payload_sha256: String,
    authority: SenderAuthorityDecision,
    summary: String,
    superseded: bool,
    superseded_by: Option<String>,
    cancelled: bool,
    delayed: bool,
    stale_source: bool,
    commissioned_work: bool,
    verified_completion: bool,
) -> ThreadInputRecord {
    ThreadInputRecord {
        input_id: event.input_id.clone(),
        payload_sha256,
        sender: event.sender.clone(),
        scope: event.scope.clone(),
        observed_at: event.observed_at.clone(),
        authority,
        summary,
        delivery_count: 1,
        superseded,
        superseded_by,
        supersedes_input_id: event.supersedes_input_id.clone(),
        cancelled,
        delayed,
        stale_source,
        commissioned_work,
        verified_completion,
        grants_readiness: verified_completion,
        requires_human_approval: false,
    }
}

fn contains_forbidden_transcript_key(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.trim().to_ascii_lowercase();
                if FORBIDDEN_TRANSCRIPT_KEYS.iter().any(|bad| lower == *bad) {
                    return true;
                }
                if contains_forbidden_transcript_key(v) {
                    return true;
                }
            }
            false
        }
        Value::Array(items) => items.iter().any(contains_forbidden_transcript_key),
        Value::String(s) => contains_sensitive_material(s),
        _ => false,
    }
}

fn repo_ids_match(left: &str, right: &str) -> bool {
    let norm = |raw: &str| {
        raw.trim()
            .trim_start_matches("repo:")
            .trim_end_matches(".git")
            .to_ascii_lowercase()
    };
    norm(left) == norm(right)
}

fn sanitize_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_space = false;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out.trim().to_string()
}
