//! Amnion is a calm, foreground terminal projection client for Pincher and Decapod state.
//!
//! The projection layer is independent from terminal rendering and from Pincher
//! transports. Pincher owns execution and runtime events (`pincher.host.v1`);
//! Decapod owns authoritative governance truth; Amnion projects reconciled state
//! and routes receipt-backed human actions without ever fabricating authority.

pub mod actions;
pub mod app;
pub mod decapod_enrichment;
pub mod events;
pub mod fixtures;
pub mod pincher_adapter;
pub mod projection;
pub mod sources;
pub mod ui;

pub use actions::{
    ActionAckStatus, ActionCorrelation, ActionExecutor, ActionOperation, ActionReceipt,
    ActionReceiptAck, ActionRouter, ContextualRequest, DEFAULT_ACTION_TIMEOUT_MS, DecisionAction,
    ERR_CLOUD_AUTHORITY_UNVERIFIED, ERR_LOCAL_AUTHORITY_RECEIPT_REQUIRED, GuardedActionRouter,
    PendingAckLifecycle, PendingActionRequest, PincherActionRouter, ReceiptAckLedger,
    ReceiptAckOutcome, ReceiptAckRejection, ReceiptState,
};
pub use app::{App, DetailTab, InputMode, UiPreferences, Verbosity};
pub use decapod_enrichment::{
    DecapodEnrichmentAdapter, DecapodEnrichmentConfig, DecapodEnrichmentReport, DecapodSourceMode,
};
pub use events::{
    PINCHER_HOST_SCHEMA_V1, ProviderErrorDisposition, ProviderErrorEvent, RequestMode,
    RunModelBinding, SELECTION_CONTEXT_SCHEMA_V1, SelectionContext, SelectionContextError,
    SelectionEntityKind, SelectionProvenance, SelectionRevalidation, SelectionScope, SourceEvent,
    SourceFreshness, SourceType,
};
pub use pincher_adapter::{
    DecisionSubmissionRequest, InitRepoRequest, InitRepoResponse, ModelCatalogEntry,
    ModelCatalogResponse, PincherClient, PincherClientError, PincherPollResult,
    PincherSourceAdapter, PincherSourceConfig, ProviderStatusSnapshot, ProviderUpdateRequest,
    canonical_repo_id,
};
pub use projection::{
    AttentionCategory, AttentionInbox, AttentionItem, AttentionKind, AttentionNotificationPolicy,
    AuthoritativeProofState, CanonicalValidationReceipt, IntentProjection, PendingDecision,
    ProjectionEngine, Reducer, RunProjection, SessionSummary,
};
