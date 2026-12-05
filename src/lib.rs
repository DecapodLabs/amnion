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

pub use actions::{ActionReceipt, ActionRouter, DecisionAction, PincherActionRouter, ReceiptState};
pub use app::{App, DetailTab, InputMode, UiPreferences, Verbosity};
pub use decapod_enrichment::{
    DecapodEnrichmentAdapter, DecapodEnrichmentConfig, DecapodEnrichmentReport, DecapodSourceMode,
};
pub use events::{PINCHER_HOST_SCHEMA_V1, SourceEvent, SourceFreshness, SourceType};
pub use pincher_adapter::{PincherPollResult, PincherSourceAdapter, PincherSourceConfig};
pub use projection::{IntentProjection, Reducer};
