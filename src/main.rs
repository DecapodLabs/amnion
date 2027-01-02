use amnion::actions::{ActionReceipt, ActionRouter, PincherActionRouter, ReadOnlyActionRouter};
use amnion::app::{App, UiPreferences};
use amnion::decapod_enrichment::{
    DecapodEnrichmentAdapter, DecapodEnrichmentConfig, DecapodSourceMode,
};
use amnion::decapod_todo::{
    DecapodBackendPosture, DecapodTodoDraft, DecapodTodoRecord, PostmortemBundleV1,
    PostmortemHardeningPlan, SdlcEvidenceSelection, author_decapod_todo, build_todo_add_args,
    detect_repo_backend, list_decapod_todos_with_status,
};
use amnion::events::{
    RevisionAnchor, SelectionContext, SelectionEntityKind, SourceFreshness, now_iso8601,
};
use amnion::fleet::{
    FleetPortfolioProjection, GroupConvergenceProjection, GroupManifestV1, HandoffEnvelopeV2,
    demo_fleet_portfolio,
};
use amnion::pincher_adapter::{
    ModelCatalogEntry, PincherClient, PincherSourceAdapter, PincherSourceConfig,
    ProviderStatusSnapshot, ProviderUpdateRequest, canonical_repo_id,
};
use amnion::projection::{AttentionInbox, InquisitionProjection, IntentProjection, Reducer};
use amnion::ticket_intake::{
    CandidateMappingPreviewer, CanonicalIntentEnvelope, DecapodEvalSafetyGate, ExternalEventKind,
    ExternalSignalEvent, IntentIntakePipeline, IntentSyncPolicy, ManualIntentAdapter,
    MirrorOptions, TicketAdapterConfig, TicketProviderKind, VerifiedStatusTransition,
    adapter_for_provider,
};
use amnion::unattended_intake::{
    DURABLE_HUMAN_DECISION_SCHEMA_V1, DurableDecisionStore, HumanDecisionResponseKind,
    LiveDecisionRespondRequest, LiveDecisionResumeRequest, ReturnToWorkDigest,
    admit_durable_decision_resume_live, check_durable_decision_resume_readonly,
    demo_durable_decision_store, pinned_cursor_from_projections,
    render_live_decision_action_report, render_terminal_digest, respond_to_durable_decision_live,
};
use amnion::warroom::{
    GroupScorecardRollup, IncidentWarRoomState, RepoScorecardV1, demo_group_scorecard,
    demo_repo_scorecard, demo_warroom_state,
};
use amnion::workbench::{PrReviewWorkbench, demo_pr_workbench};
use amnion::{fixtures, ui};
use clap::builder::styling::{Effects, RgbColor, Style as ClapStyle, Styles as ClapStyles};
use clap::{Parser, Subcommand};
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn molecular_cli_styles() -> ClapStyles {
    ClapStyles::styled()
        .header(
            ClapStyle::new()
                .fg_color(Some(RgbColor(224, 72, 38).into()))
                .effects(Effects::BOLD),
        )
        .usage(
            ClapStyle::new()
                .fg_color(Some(RgbColor(243, 240, 232).into()))
                .effects(Effects::BOLD),
        )
        .literal(
            ClapStyle::new()
                .fg_color(Some(RgbColor(124, 198, 232).into()))
                .effects(Effects::BOLD),
        )
        .placeholder(ClapStyle::new().fg_color(Some(RgbColor(152, 158, 172).into())))
        .valid(
            ClapStyle::new()
                .fg_color(Some(RgbColor(110, 207, 158).into()))
                .effects(Effects::BOLD),
        )
        .invalid(
            ClapStyle::new()
                .fg_color(Some(RgbColor(238, 108, 108).into()))
                .effects(Effects::BOLD),
        )
        .error(
            ClapStyle::new()
                .fg_color(Some(RgbColor(238, 108, 108).into()))
                .effects(Effects::BOLD),
        )
}

#[derive(Debug, Parser)]
#[command(
    name = "amnion",
    version,
    styles = molecular_cli_styles(),
    about = "A calm terminal projection client for governed agent work",
    long_about = "Amnion — Calm terminal projection client for Decapod-governed agent work backed by Pincher.\n\nAmnion renders reconciled governance state, progressive custody drill-downs, and\nreceipt-backed session controls without turning the terminal into a raw log firehose.",
    after_help = "Quick Start:\n  amnion --fixture          Explore all contract states with deterministic local fixtures\n  amnion --repo .           Watch live Pincher runs and read-only Decapod custody\n  amnion --monochrome       Disable truecolor styling (also honored automatically via NO_COLOR)\n\nAuthority Boundary:\n  Amnion (projection & controls)  ·  Pincher (execution runtime)  ·  Decapod (governance truth)"
)]
struct Cli {
    /// Repository path to inspect (defaults to current working directory)
    #[arg(long, global = true)]
    repo: Option<PathBuf>,

    /// Path to a `decapod.federation.group.v1` manifest (JSON or TOML) for multi-repo Portfolio Inbox
    #[arg(long, global = true)]
    group: Option<PathBuf>,

    /// Directory to scan read-only for local Decapod repositories
    #[arg(long, global = true)]
    scan: Option<PathBuf>,

    /// Path to the Pincher CLI binary
    #[arg(long, global = true)]
    pincher_bin: Option<PathBuf>,

    /// Base URL of a running `pincher serve` HTTP endpoint
    #[arg(long, global = true)]
    pincher_url: Option<String>,

    /// Enforce strict local-only loopback policy (fail closed on non-loopback endpoints with zero outbound cloud calls)
    #[arg(long, global = true)]
    local_only: bool,

    /// Optional Pincher HTTP connect timeout in milliseconds (overrides default 5000ms)
    #[arg(long, global = true)]
    http_connect_timeout_ms: Option<u64>,

    /// Optional Pincher HTTP read timeout in milliseconds (overrides default 60000ms for local prefill/explain)
    #[arg(long, global = true)]
    http_read_timeout_ms: Option<u64>,

    /// Directory containing persisted `pincher.host.v1` JSONL event files
    #[arg(long)]
    events_dir: Option<PathBuf>,

    /// Path to the Decapod CLI binary
    #[arg(long, global = true)]
    decapod_bin: Option<PathBuf>,

    /// Optional path to a durable asynchronous human decisions JSON snapshot
    #[arg(long, global = true)]
    decisions_file: Option<PathBuf>,

    /// Use deterministic local fixture scenarios instead of live Pincher/Decapod sources
    #[arg(long, global = true)]
    fixture: bool,

    /// Disable colors (also honored automatically when NO_COLOR is set)
    #[arg(long)]
    monochrome: bool,

    /// Output JSON and exit
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Author or list Decapod todos directly without requiring an LLM provider
    Todo {
        #[command(subcommand)]
        action: TodoCommand,
    },
    /// Inspect read-only Decapod Inquisition & SDLC enrichment (Terminal Inquisition Lens)
    Inquisition {
        /// Render the deterministic degraded-binary fixture state (requires --fixture)
        #[arg(long)]
        degraded: bool,
    },
    /// Ticket-manager-agnostic intent intake & verified status mirroring (decapod.intent.intake.v1)
    Intake {
        #[command(subcommand)]
        action: IntakeCommand,
    },
    /// Multi-repo group Portfolio Inbox, FleetDispute triage, handoffs & delivery approvals
    Fleet,
    /// Interactive Agent-PR Review Workbench & Pre-Merge Simulation report
    Review {
        /// Emphasize pre-merge counterfactual simulation preconditions in text output
        #[arg(long)]
        simulate: bool,
    },
    /// Terminal Incident War-Room triage and closed-loop PostmortemHardeningPlan handoff
    Warroom {
        /// Generate and emit a `decapod.postmortem.v1` hardening plan from the War-Room incident
        #[arg(long)]
        capture_postmortem: bool,
    },
    /// Engineering Maturity Scorecard monitor (`decapod.scorecard.v1`) for repo or group
    Scorecard,
    /// Opt-in pinned-cursor return-to-work evidence digest derived from canonical receipts
    Digest {
        /// Pinned observation cursor identifier
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Discover models from a running Pincher endpoint (`GET /v1/models`, pass-through, zero cloud calls in --local-only)
    Models,
    /// Inspect or select the active Pincher provider/model (`GET`/`POST /v1/provider`, pass-through)
    Provider {
        #[command(subcommand)]
        action: ProviderCommand,
    },
    /// Retrieve, respond to, or admit resume for durable human-only decisions
    Decisions {
        /// Optional repository filter (used when listing outstanding decisions)
        #[arg(long)]
        repo_id: Option<String>,
        #[command(subcommand)]
        action: Option<DecisionCommand>,
    },
}

#[derive(Debug, Subcommand)]
enum ProviderCommand {
    /// Fetch active Pincher provider/model status (`GET /v1/provider`)
    Status,
    /// Select active Pincher provider/model (`POST /v1/provider`)
    Select {
        /// Provider identifier (e.g. ollama, llama_cpp, mlx, local_openai)
        #[arg(long)]
        provider: String,
        /// Exact model identifier advertised by the runtime
        #[arg(long)]
        model: String,
        /// Optional backend base URL (must be loopback when --local-only is set)
        #[arg(long)]
        base_url: Option<String>,
        /// Optional reasoning effort tier forwarded verbatim to Pincher
        #[arg(long)]
        reasoning_effort: Option<String>,
        /// Optional egress scope (`local_only` or `hosted`)
        #[arg(long)]
        egress_scope: Option<String>,
        /// Request Pincher to persist provider selection
        #[arg(long)]
        persist: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DecisionCommand {
    /// List durable outstanding human-only decisions (strictly read-only; never mutates or locks store)
    List {
        /// Optional repository filter
        #[arg(long)]
        repo_id: Option<String>,
    },
    /// Respond to a durable human decision via `DurableDecisionStore::update_locked` + strict Decapod/Git readback
    Respond {
        /// Target durable decision identifier
        #[arg(long)]
        decision_id: String,
        /// Optional idempotency response identifier (auto-generated if omitted)
        #[arg(long)]
        response_id: Option<String>,
        /// Optional decision revision pin (defaults to current stored revision)
        #[arg(long)]
        decision_revision: Option<u32>,
        /// Authorized actor principal (defaults to AMNION_ACTOR / human:$USER)
        #[arg(long)]
        actor: Option<String>,
        /// Response kind: approve, deny, or revise_scope
        #[arg(long, default_value = "approve")]
        kind: String,
        /// Revised scope string (required when --kind revise_scope)
        #[arg(long)]
        revised_scope: Option<String>,
        /// Concise rationale (secret-checked fail-closed)
        #[arg(long, default_value = "Recorded via Amnion CLI")]
        rationale: String,
        /// Optional custody grant identifier
        #[arg(long)]
        grant_id: Option<String>,
        /// Explicitly mark the required custody grant inactive (fail-closed)
        #[arg(long)]
        grant_inactive: bool,
        /// Optional repository identifier override (verified against decision subject)
        #[arg(long)]
        repo_id: Option<String>,
        /// Optional Decapod task identifier override (verified against decision subject)
        #[arg(long)]
        task_id: Option<String>,
        /// Optional Git subject revision override (verified against live HEAD & decision subject)
        #[arg(long)]
        subject_rev: Option<String>,
        /// Optional expected live Decapod lease generation pin
        #[arg(long)]
        expected_generation: Option<u64>,
        /// Optional reconstructed `#67` handoff summary JSON (`amnion.handoff-summary.v2`)
        #[arg(long)]
        handoff_file: Option<PathBuf>,
        /// Explicit open check obligations retained on both admission and rejection (repeatable)
        #[arg(long)]
        open_check: Vec<String>,
        /// Optional RFC3339 evaluation timestamp (defaults to current UTC time)
        #[arg(long)]
        now: Option<String>,
        /// Atomically admit and consume single-use resume inside the same locked update
        #[arg(long)]
        admit_resume: bool,
    },
    /// Admit and consume a single-use resume via `DurableDecisionStore::update_locked` + strict Decapod/Git readback
    Resume {
        /// Target durable decision identifier
        #[arg(long)]
        decision_id: String,
        /// Optional repository identifier override (verified against decision subject)
        #[arg(long)]
        repo_id: Option<String>,
        /// Optional Decapod task identifier override (verified against decision subject)
        #[arg(long)]
        task_id: Option<String>,
        /// Optional Git subject revision override (verified against live HEAD & decision subject)
        #[arg(long)]
        subject_rev: Option<String>,
        /// Optional custody grant identifier
        #[arg(long)]
        grant_id: Option<String>,
        /// Explicitly mark the required custody grant inactive (fail-closed)
        #[arg(long)]
        grant_inactive: bool,
        /// Optional expected live Decapod lease generation pin
        #[arg(long)]
        expected_generation: Option<u64>,
        /// Optional reconstructed `#67` handoff summary JSON (`amnion.handoff-summary.v2`)
        #[arg(long)]
        handoff_file: Option<PathBuf>,
        /// Explicit open check obligations retained on both admission and rejection (repeatable)
        #[arg(long)]
        open_check: Vec<String>,
        /// Optional RFC3339 evaluation timestamp (defaults to current UTC time)
        #[arg(long)]
        now: Option<String>,
        /// Perform read-only admissibility check via `load_from_path` without locking or mutating store
        #[arg(long)]
        check_only: bool,
    },
}

#[derive(Debug, Subcommand)]
enum TodoCommand {
    /// Author a structured Decapod todo via `decapod todo add --format json --headless`
    Add {
        /// Task title (use `--` before titles starting with `-`)
        title: String,

        /// Detailed description of what should be changed
        #[arg(long)]
        description: Option<String>,

        /// Priority level (critical, high, medium, low)
        #[arg(long)]
        priority: Option<String>,

        /// Comma-separated tags
        #[arg(long)]
        tags: Option<String>,

        /// Optional scope constraint
        #[arg(long)]
        scope: Option<String>,

        /// Optional external reference (e.g. issue or PR URL)
        #[arg(long = "ref")]
        reference: Option<String>,

        /// Resumable operation ID for remote backend retries
        #[arg(long)]
        operation_id: Option<String>,

        /// Optionally dispatch the authored todo to Pincher immediately with its todo_id
        #[arg(long)]
        dispatch_pincher: bool,
    },
    /// List Decapod todos via `decapod todo list --format json --headless`
    List {
        /// Optional status filter passed to `decapod todo list --status`
        #[arg(long)]
        status: Option<String>,
    },
    /// Author an evidence-anchored Decapod todo from an SDLC or compliance signal (#27)
    FromSdlc {
        /// Signal kind (ci_run, iac_stack, runtime_service, telemetry_signal, supply_chain_finding, compliance_gap)
        #[arg(long)]
        kind: String,

        /// Canonical `sdlc:` or `xrepo:` reference
        #[arg(long = "ref")]
        reference: String,

        /// Exact Git commit SHA anchoring the signal
        #[arg(long)]
        commit_sha: String,

        /// Optional Git branch anchoring the signal
        #[arg(long)]
        branch: Option<String>,

        /// Optional Git tag anchoring the signal
        #[arg(long)]
        tag: Option<String>,

        /// Task title
        #[arg(long)]
        title: String,

        /// Empirical summary (automatically secret-redacted before persistence)
        #[arg(long)]
        summary: String,

        /// Optional artifact or check identifier
        #[arg(long)]
        check_id: Option<String>,

        /// Optional failure signature for deduplication
        #[arg(long)]
        failure_signature: Option<String>,

        /// Optional priority override (critical, high, medium, low)
        #[arg(long)]
        priority: Option<String>,

        /// Optional scope override
        #[arg(long)]
        scope: Option<String>,

        /// Preview deterministic draft and argv without calling Decapod
        #[arg(long)]
        dry_run: bool,
    },
    /// Generate closed-loop remediation todo, regression claim, and living-spec drafts from an accepted `decapod.postmortem.v1` JSON file (#27)
    FromPostmortem {
        /// Path to an accepted `decapod.postmortem.v1` JSON bundle
        #[arg(long)]
        file: PathBuf,

        /// Preview hardening plan without persisting the todo to Decapod
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
enum IntakeCommand {
    /// Preview a versioned candidate mapping from an external issue or CI event without creating work or mutating external systems (#34)
    Preview {
        /// External source or ticket provider (github_issues, github_actions, jira, linear, gitlab_issues, shortcut, ci_webhook, manual)
        #[arg(long)]
        provider: String,

        /// Path to a redacted external issue or CI JSON payload
        #[arg(long)]
        file: PathBuf,

        /// Actual repository slug (`owner/repo`) expected by this workspace
        #[arg(long)]
        actual_repo: String,

        /// Versioned candidate mapping rule identifier (e.g. intake.rule.v1)
        #[arg(long, default_value = "intake.rule.v1")]
        rule_version: String,

        /// Optional synthetic event delivery identifier
        #[arg(long)]
        event_id: Option<String>,

        /// Optional external event kind (issue, ci_run, pull_request)
        #[arg(long, default_value = "issue")]
        event_kind: String,

        /// Optional source revision (Git commit SHA) override
        #[arg(long)]
        source_revision: Option<String>,

        /// Optional requested task scope
        #[arg(long)]
        scope: Option<String>,

        /// Optional repository/project slug hint when omitted from raw payload
        #[arg(long)]
        project: Option<String>,
    },
    /// Normalize an external ticket JSON payload or direct prompt into `decapod.intent.intake.v1`
    Normalize {
        /// Ticket provider (github, jira, linear, gitlab, shortcut, manual)
        #[arg(long)]
        provider: String,

        /// Path to a raw provider API/webhook JSON payload
        #[arg(long)]
        file: Option<PathBuf>,

        /// Direct human prompt text (for zero-tracker `manual` mode)
        #[arg(long)]
        prompt: Option<String>,

        /// Optional title (for `manual` mode)
        #[arg(long)]
        title: Option<String>,

        /// Optional repository/project slug (`owner/repo` for GitHub, `group/project` for GitLab)
        #[arg(long)]
        project: Option<String>,

        /// Sync policy (intake_only | mirror_verified_status)
        #[arg(long, default_value = "intake_only")]
        sync_policy: String,
    },
    /// Normalize, run fail-closed `decapod eval`, and author an idempotent Decapod todo
    Submit {
        /// Ticket provider (github, jira, linear, gitlab, shortcut, manual)
        #[arg(long)]
        provider: String,

        /// Path to a raw provider API/webhook JSON payload
        #[arg(long)]
        file: Option<PathBuf>,

        /// Direct human prompt text (for zero-tracker `manual` mode)
        #[arg(long)]
        prompt: Option<String>,

        /// Optional title (for `manual` mode)
        #[arg(long)]
        title: Option<String>,

        /// Optional repository/project slug
        #[arg(long)]
        project: Option<String>,

        /// Sync policy (intake_only | mirror_verified_status)
        #[arg(long, default_value = "intake_only")]
        sync_policy: String,

        /// Run `decapod eval` and build exact args without persisting to Decapod
        #[arg(long)]
        dry_run: bool,
    },
    /// Mirror a verified Decapod state transition back to the originating ticket manager
    Mirror {
        /// Ticket provider (github, jira, linear, gitlab, shortcut, manual)
        #[arg(long)]
        provider: String,

        /// Path to a normalized `decapod.intent.intake.v1` JSON file or raw ticket JSON
        #[arg(long)]
        file: PathBuf,

        /// Verified transition state (claimed | validated | merged | blocked)
        #[arg(long)]
        state: String,

        /// Authoritative Decapod todo ID
        #[arg(long)]
        todo_id: String,

        /// Agent ID (for `claimed`)
        #[arg(long)]
        agent_id: Option<String>,

        /// Exact commit SHA (required for `validated` and `merged`)
        #[arg(long)]
        commit_sha: Option<String>,

        /// Exact branch (required for `validated` and `merged`)
        #[arg(long)]
        branch: Option<String>,

        /// Optional Git tag
        #[arg(long)]
        tag: Option<String>,

        /// Decapod validation receipt ID (required for `validated` and `merged`)
        #[arg(long)]
        receipt_id: Option<String>,

        /// Optional PR URL
        #[arg(long)]
        pr_url: Option<String>,

        /// Reason code (required for `blocked`)
        #[arg(long)]
        reason_code: Option<String>,

        /// Concise escalation summary (required for `blocked`)
        #[arg(long)]
        summary: Option<String>,

        /// Optional repository/project slug
        #[arg(long)]
        project: Option<String>,

        /// Optional provider API base URL
        #[arg(long)]
        base_url: Option<String>,

        /// Preview outbound comment and endpoint without sending network requests
        #[arg(long)]
        dry_run: bool,

        /// Explicitly opt in to live outbound HTTP mirroring using host environment credentials
        #[arg(long)]
        opt_in_live: bool,
    },
}

#[derive(Debug, Serialize)]
struct TodoAddOutput {
    schema_version: &'static str,
    id: String,
    title: String,
    backend: DecapodBackendPosture,
    handoff_prompt: String,
    short_command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pincher_receipt: Option<ActionReceipt>,
}

#[derive(Debug, Serialize)]
struct TodoListOutput {
    schema_version: &'static str,
    repo: String,
    backend: DecapodBackendPosture,
    count: usize,
    items: Vec<DecapodTodoRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<String>,
}

#[derive(Debug, Serialize)]
struct ProjectionSnapshot {
    schema_version: &'static str,
    amnion_version: &'static str,
    repo: String,
    source: String,
    pincher_freshness: SourceFreshness,
    decapod_freshness: SourceFreshness,
    decapod_mode: DecapodSourceMode,
    projections: Vec<IntentProjection>,
    inbox: AttentionInbox,
    selection_context: Option<SelectionContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inquisition: Option<InquisitionProjection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fleet_portfolio: Option<FleetPortfolioProjection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pr_workbench: Option<PrReviewWorkbench>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warroom: Option<IncidentWarRoomState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scorecard: Option<RepoScorecardV1>,
    diagnostics: Vec<String>,
}

struct LiveRuntime {
    repo: PathBuf,
    pincher: PincherSourceAdapter,
    decapod: DecapodEnrichmentAdapter,
    reducer: Reducer,
    pincher_freshness: SourceFreshness,
    decapod_freshness: SourceFreshness,
    decapod_mode: DecapodSourceMode,
    latest_inquisition: Option<InquisitionProjection>,
    diagnostics: Vec<String>,
}

impl LiveRuntime {
    fn new(cli: &Cli, repo: PathBuf) -> Self {
        let mut pincher_cfg = PincherSourceConfig::for_repo(&repo);
        if let Some(dir) = &cli.events_dir {
            pincher_cfg = pincher_cfg.with_events_dir(dir);
        }
        if let Some(url) = &cli.pincher_url {
            pincher_cfg = pincher_cfg.with_pincher_url(url);
        }
        if cli.local_only {
            pincher_cfg = pincher_cfg.with_local_only(true);
        }
        if let Some(connect_ms) = cli.http_connect_timeout_ms {
            pincher_cfg = pincher_cfg.with_connect_timeout_ms(connect_ms);
        }
        if let Some(read_ms) = cli.http_read_timeout_ms {
            pincher_cfg = pincher_cfg.with_read_timeout_ms(read_ms);
        }
        if let Some(bin) = &cli.pincher_bin {
            pincher_cfg = pincher_cfg.with_pincher_bin(bin);
        }

        let mut decapod_cfg = DecapodEnrichmentConfig::for_repo(&repo);
        if let Some(bin) = &cli.decapod_bin {
            decapod_cfg = decapod_cfg.with_decapod_bin(bin);
        }

        Self {
            repo,
            pincher: PincherSourceAdapter::new(pincher_cfg),
            decapod: DecapodEnrichmentAdapter::new(decapod_cfg),
            reducer: Reducer::new(),
            pincher_freshness: SourceFreshness::Unknown,
            decapod_freshness: SourceFreshness::Unknown,
            decapod_mode: DecapodSourceMode::Unavailable,
            latest_inquisition: None,
            diagnostics: Vec::new(),
        }
    }

    fn refresh(&mut self) -> Vec<IntentProjection> {
        self.diagnostics.clear();
        let poll = self.pincher.poll();
        self.pincher_freshness = poll.freshness;
        self.diagnostics.extend(poll.diagnostics);
        if !poll.events.is_empty() {
            self.reducer.apply_batch(poll.events);
        }

        let current = self.reducer.state().projections();
        let enrich = self.decapod.enrich(&current);
        self.decapod_freshness = enrich.freshness;
        self.decapod_mode = enrich.source_mode;
        self.latest_inquisition = enrich.inquisition;
        self.diagnostics.extend(enrich.diagnostics);
        if !enrich.events.is_empty() {
            self.reducer.apply_batch(enrich.events);
        }

        self.reducer.state().projections()
    }

    fn source_label(&self) -> String {
        self.pincher.transport_label()
    }
}

#[derive(Debug)]
struct ReportedJsonError;

impl std::fmt::Display for ReportedJsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("command failed (structured JSON error emitted)")
    }
}

impl std::error::Error for ReportedJsonError {}

fn print_cli_error(message: &str, monochrome: bool) {
    let clean = message.trim();
    if io::stderr().is_terminal() && !monochrome && std::env::var_os("NO_COLOR").is_none() {
        eprintln!(
            "\x1b[1;38;2;224;72;38m◈ amnion\x1b[0m \x1b[38;2;104;111;126m·\x1b[0m \x1b[1;38;2;238;108;108merror:\x1b[0m \x1b[38;2;243;240;232m{clean}\x1b[0m"
        );
    } else {
        eprintln!("amnion: {clean}");
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let monochrome = cli.monochrome || std::env::var_os("NO_COLOR").is_some();
    match run(&cli, monochrome) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if err.downcast_ref::<ReportedJsonError>().is_none() {
                print_cli_error(&err.to_string(), monochrome);
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli, monochrome: bool) -> Result<(), Box<dyn std::error::Error>> {
    let repo = cli
        .repo
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    match &cli.command {
        Some(Commands::Todo { action }) => return run_todo_command(cli, &repo, action),
        Some(Commands::Inquisition { degraded }) => {
            return run_inquisition_command(cli, &repo, *degraded);
        }
        Some(Commands::Intake { action }) => return run_intake_command(cli, &repo, action),
        Some(Commands::Fleet) => return run_fleet_command(cli, &repo),
        Some(Commands::Review { simulate }) => return run_review_command(cli, &repo, *simulate),
        Some(Commands::Warroom { capture_postmortem }) => {
            return run_warroom_command(cli, &repo, *capture_postmortem);
        }
        Some(Commands::Scorecard) => return run_scorecard_command(cli, &repo),
        Some(Commands::Digest { cursor }) => {
            return run_digest_command(
                cli,
                &repo,
                cursor.as_deref(),
                cli.decisions_file.as_deref(),
            );
        }
        Some(Commands::Models) => return run_models_command(cli),
        Some(Commands::Provider { action }) => return run_provider_command(cli, action),
        Some(Commands::Decisions { repo_id, action }) => {
            return run_decisions_command(
                cli,
                &repo,
                cli.decisions_file.as_deref(),
                repo_id.as_deref(),
                action.as_ref(),
            );
        }
        None => {}
    }

    if cli.json {
        return run_json_snapshot(cli, &repo);
    }

    let (mut app, mut live_runtime, router): (App, Option<LiveRuntime>, Box<dyn ActionRouter>) =
        if cli.fixture {
            let state = Reducer::new().reduce(fixtures::demo_events());
            let mut app = App::new(state.projections());
            let demo_inq = fixtures::demo_inquisition_projection();
            app.set_fleet_portfolio(Some(demo_fleet_portfolio()));
            app.set_pr_workbench(Some(demo_pr_workbench(&demo_inq)));
            app.set_warroom(Some(demo_warroom_state(&demo_inq)));
            app.set_repo_scorecard(Some(demo_repo_scorecard()));
            app.set_group_scorecard(Some(demo_group_scorecard()));
            if cli.decisions_file.is_some() {
                app.set_durable_decisions_path(cli.decisions_file.clone());
            } else {
                app.set_outstanding_decisions(
                    demo_durable_decision_store()
                        .retrieve_outstanding(None, "2026-12-24T18:10:00Z"),
                );
            }
            app.set_source_metadata(
                "fixture/replay",
                SourceFreshness::Fresh,
                SourceFreshness::Fresh,
            );
            (app, None, Box::new(ReadOnlyActionRouter::fixture()))
        } else {
            let mut runtime = LiveRuntime::new(cli, repo.clone());
            let projections = runtime.refresh();
            let mut app = App::new(projections);
            let repo_id = canonical_repo_id(&repo);
            app.set_default_repo_id(repo_id.clone());
            app.set_decapod_config(detect_repo_backend(&repo), cli.decapod_bin.clone());
            app.set_durable_decisions_path(cli.decisions_file.clone());
            app.set_inquisition_override(runtime.latest_inquisition.clone());
            if let Ok(Some(fleet)) = load_fleet_portfolio(cli, &repo) {
                let group_sc = GroupScorecardRollup::evaluate_group_live(
                    &fleet.group,
                    cli.decapod_bin.as_deref(),
                );
                app.set_group_scorecard(Some(group_sc));
                app.set_fleet_portfolio(Some(fleet));
            }
            if let Some(ref inq) = runtime.latest_inquisition {
                let wb = PrReviewWorkbench::evaluate_live(
                    &repo,
                    &repo_id,
                    inq,
                    cli.decapod_bin.as_deref(),
                );
                app.set_repo_scorecard(Some(wb.scorecard.clone()));
                app.set_pr_workbench(Some(wb));
                app.set_warroom(Some(IncidentWarRoomState::from_inquisition(&repo_id, inq)));
            } else {
                let sc = RepoScorecardV1::evaluate_live(
                    &repo,
                    &repo_id,
                    None,
                    cli.decapod_bin.as_deref(),
                );
                app.set_repo_scorecard(Some(sc));
            }
            app.set_source_metadata(
                runtime.source_label(),
                runtime.pincher_freshness.clone(),
                runtime.decapod_freshness.clone(),
            );
            app.set_local_only(cli.local_only);
            let mut router =
                PincherActionRouter::new(cli.pincher_bin.clone(), cli.pincher_url.clone(), None)
                    .with_local_only(cli.local_only);
            if let Some(connect_ms) = cli.http_connect_timeout_ms {
                router = router.with_connect_timeout_ms(connect_ms);
            }
            if let Some(read_ms) = cli.http_read_timeout_ms {
                router = router.with_read_timeout_ms(read_ms);
            }
            (app, Some(runtime), Box::new(router))
        };

    app.set_monochrome(monochrome);

    let prefs_path = UiPreferences::default_path();
    if let Some(ref path) = prefs_path
        && let Some(prefs) = UiPreferences::load_from(path)
    {
        app.apply_preferences(&prefs);
    }

    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(
            "interactive terminal (TTY) required for TUI — pass `--json` for structured output or run `amnion --help`"
                .into(),
        );
    }

    enable_raw_mode().map_err(|err| {
        format!(
            "interactive terminal unavailable ({err}) — run in a TTY, pass `--json` for structured output, or run `amnion --help`"
        )
    })?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = run_tui(
        &mut terminal,
        &mut app,
        live_runtime.as_mut(),
        router.as_ref(),
        &repo,
    );

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    if let Some(ref path) = prefs_path {
        let _ = app.to_preferences().save_to(path);
    }

    result
}

fn run_todo_command(
    cli: &Cli,
    repo: &Path,
    action: &TodoCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        TodoCommand::Add {
            title,
            description,
            priority,
            tags,
            scope,
            reference,
            operation_id,
            dispatch_pincher,
        } => {
            let mut draft = DecapodTodoDraft::new(title);
            draft.description = description.clone();
            draft.priority = priority.clone();
            draft.tags = tags.clone();
            draft.scope = scope.clone();
            draft.reference = reference.clone();
            draft.operation_id = operation_id.clone();

            match author_decapod_todo(repo, &draft, cli.decapod_bin.as_deref()) {
                Ok(authored) => {
                    let pincher_receipt = if *dispatch_pincher {
                        let mut router = PincherActionRouter::new(
                            cli.pincher_bin.clone(),
                            cli.pincher_url.clone(),
                            None,
                        )
                        .with_local_only(cli.local_only);
                        if let Some(connect_ms) = cli.http_connect_timeout_ms {
                            router = router.with_connect_timeout_ms(connect_ms);
                        }
                        if let Some(read_ms) = cli.http_read_timeout_ms {
                            router = router.with_read_timeout_ms(read_ms);
                        }
                        Some(router.submit_intent_for_todo(
                            repo,
                            &authored.handoff_prompt,
                            &authored.id,
                        ))
                    } else {
                        None
                    };
                    if cli.json {
                        let payload = TodoAddOutput {
                            schema_version: "amnion.decapod_todo.v1",
                            id: authored.id,
                            title: authored.title,
                            backend: authored.backend,
                            handoff_prompt: authored.handoff_prompt,
                            short_command: authored.short_command,
                            operation_id: authored.operation_id,
                            root: authored.root,
                            pincher_receipt,
                        };
                        println!("{}", serde_json::to_string_pretty(&payload)?);
                    } else {
                        println!("Created Decapod todo: {}", authored.id);
                        println!("Backend: {}", authored.backend.label());
                        println!("Title: {}", authored.title);
                        println!("Agent handoff: {}", authored.handoff_prompt);
                        println!("Quick prompt: {}", authored.short_command);
                        if let Some(op) = authored.operation_id {
                            println!("Operation ID: {op}");
                        }
                        if let Some(receipt) = pincher_receipt {
                            println!(
                                "Pincher dispatch [{}]: {}",
                                receipt.state.label(),
                                receipt.message
                            );
                        }
                    }
                    Ok(())
                }
                Err(err) => {
                    if cli.json {
                        let payload = serde_json::json!({
                            "schema_version": "amnion.decapod_todo.error.v1",
                            "error": err,
                            "message": err.to_string(),
                            "operation_id": err.operation_id(),
                        });
                        eprintln!("{}", serde_json::to_string_pretty(&payload)?);
                        return Err(Box::new(ReportedJsonError));
                    }
                    Err(Box::new(err))
                }
            }
        }
        TodoCommand::List { status } => {
            match list_decapod_todos_with_status(
                repo,
                status.as_deref(),
                cli.decapod_bin.as_deref(),
            ) {
                Ok(list) => {
                    if cli.json {
                        let payload = TodoListOutput {
                            schema_version: "amnion.decapod_todo_list.v1",
                            repo: repo.to_string_lossy().into_owned(),
                            backend: list.backend,
                            count: list.items.len(),
                            items: list.items,
                            root: list.root,
                        };
                        println!("{}", serde_json::to_string_pretty(&payload)?);
                    } else {
                        println!(
                            "Decapod todos ({}) [backend: {}]",
                            list.items.len(),
                            list.backend.label()
                        );
                        for item in &list.items {
                            let prio = if item.priority.is_empty() {
                                "medium"
                            } else {
                                item.priority.as_str()
                            };
                            let status_lbl = if item.status.is_empty() {
                                "open"
                            } else {
                                item.status.as_str()
                            };
                            println!("- {} [{}/{}] {}", item.id, status_lbl, prio, item.title);
                        }
                    }
                    Ok(())
                }
                Err(err) => {
                    if cli.json {
                        let payload = serde_json::json!({
                            "schema_version": "amnion.decapod_todo.error.v1",
                            "error": err,
                            "message": err.to_string(),
                            "operation_id": err.operation_id(),
                        });
                        eprintln!("{}", serde_json::to_string_pretty(&payload)?);
                        return Err(Box::new(ReportedJsonError));
                    }
                    Err(Box::new(err))
                }
            }
        }
        TodoCommand::FromSdlc {
            kind,
            reference,
            commit_sha,
            branch,
            tag,
            title,
            summary,
            check_id,
            failure_signature,
            priority,
            scope,
            dry_run,
        } => {
            let entity_kind = SelectionEntityKind::parse_sdlc_kind(kind).ok_or_else(|| {
                format!(
                    "unknown SDLC kind '{kind}'; expected one of ci_run, iac_stack, runtime_service, telemetry_signal, supply_chain_finding, compliance_gap"
                )
            })?;
            let mut anchor = RevisionAnchor::new(commit_sha);
            if let Some(br) = branch {
                anchor = anchor.with_branch(br);
            }
            if let Some(t) = tag {
                anchor = anchor.with_tag(t);
            }
            let mut selection =
                SdlcEvidenceSelection::new(entity_kind, reference, anchor, title, summary);
            if let Some(cid) = check_id {
                selection = selection.with_artifact_or_check_id(cid);
            }
            if let Some(sig) = failure_signature {
                selection = selection.with_failure_signature(sig);
            }
            if let Some(prio) = priority {
                selection = selection.with_priority(prio);
            }
            if let Some(sc) = scope {
                selection = selection.with_scope(sc);
            }
            let draft = DecapodTodoDraft::from_sdlc_selection(&selection)?;
            let args = build_todo_add_args(&draft)?;
            if *dry_run {
                if cli.json {
                    let payload = serde_json::json!({
                        "schema_version": "amnion.sdlc_todo_draft.v1",
                        "dry_run": true,
                        "grants_authority": false,
                        "draft": draft,
                        "decapod_args": args,
                    });
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else {
                    println!("SDLC Todo Draft [dry-run, grants_authority=false]");
                    println!("Title: {}", draft.title);
                    println!("Ref: {}", draft.reference.as_deref().unwrap_or("-"));
                    println!(
                        "Operation ID: {}",
                        draft.operation_id.as_deref().unwrap_or("-")
                    );
                }
                return Ok(());
            }
            let authored = author_decapod_todo(repo, &draft, cli.decapod_bin.as_deref())?;
            if cli.json {
                let payload = TodoAddOutput {
                    schema_version: "amnion.decapod_todo.v1",
                    id: authored.id,
                    title: authored.title,
                    backend: authored.backend,
                    handoff_prompt: authored.handoff_prompt,
                    short_command: authored.short_command,
                    operation_id: authored.operation_id,
                    root: authored.root,
                    pincher_receipt: None,
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("Created evidence-anchored Decapod todo: {}", authored.id);
                println!("Agent handoff: {}", authored.handoff_prompt);
            }
            Ok(())
        }
        TodoCommand::FromPostmortem { file, dry_run } => {
            let raw = fs::read_to_string(file)?;
            let bundle: PostmortemBundleV1 = serde_json::from_str(&raw)?;
            let plan = PostmortemHardeningPlan::from_bundle(&bundle)?;
            let authored = if *dry_run {
                None
            } else {
                Some(author_decapod_todo(
                    repo,
                    &plan.remediation_todo,
                    cli.decapod_bin.as_deref(),
                )?)
            };
            if cli.json {
                let payload = serde_json::json!({
                    "schema_version": "amnion.postmortem_hardening_result.v1",
                    "dry_run": *dry_run,
                    "plan": plan,
                    "authored_todo": authored,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("Postmortem hardening plan for {}", plan.postmortem_id);
                println!("Remediation title: {}", plan.remediation_todo.title);
                println!(
                    "Operation ID: {}",
                    plan.remediation_todo.operation_id.as_deref().unwrap_or("-")
                );
                println!(
                    "Regression claim proposal: {} (grants_readiness={})",
                    plan.regression_claim_draft.claim_id,
                    plan.regression_claim_draft.grants_readiness
                );
                println!(
                    "Living spec proposals: {}",
                    plan.living_spec_proposals.len()
                );
                if let Some(todo) = authored {
                    println!("Authored Decapod todo: {}", todo.id);
                }
            }
            Ok(())
        }
    }
}

fn run_inquisition_command(
    cli: &Cli,
    repo: &Path,
    degraded: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let inquisition = if cli.fixture {
        if degraded {
            fixtures::degraded_inquisition_projection()
        } else {
            fixtures::demo_inquisition_projection()
        }
    } else {
        let mut cfg = DecapodEnrichmentConfig::for_repo(repo);
        if let Some(bin) = &cli.decapod_bin {
            cfg = cfg.with_decapod_bin(bin);
        }
        let adapter = DecapodEnrichmentAdapter::new(cfg);
        adapter.enrich_inquisition(None)
    };

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&inquisition)?);
    } else {
        let anchor = inquisition
            .commit_anchor
            .as_ref()
            .map(RevisionAnchor::compact_label)
            .unwrap_or_else(|| "(unpinned)".to_string());
        println!(
            "Terminal Inquisition Lens | Anchor: {anchor} | Freshness: {} | grants_current_readiness={}",
            inquisition.overall_freshness.label(),
            inquisition.grants_current_readiness
        );
        println!(
            "Capabilities: impact={} coverage={} root_cause={} delivery_chain={} handoff={}",
            inquisition.impact.status.text_badge(),
            inquisition.coverage.status.text_badge(),
            inquisition.root_cause.status.text_badge(),
            inquisition.delivery_chain.status.text_badge(),
            inquisition.handoff.status.text_badge(),
        );
        if let Some(ref broken) = inquisition.delivery_chain.first_broken_link {
            println!("First broken delivery link: [BROKEN:FIRST] {broken}");
        }
        println!(
            "SDLC signals: {} | Flaky checks: {} | Stale DR: {} | Migration blockers: {} | CBOM blockers: {} | Compliance verdicts: {}",
            inquisition.sdlc.signals.len(),
            inquisition.sdlc.flaky_checks.len(),
            inquisition.sdlc.stale_dr_drills.len(),
            inquisition.sdlc.migration_blockers.len(),
            inquisition.sdlc.cbom_blockers.len(),
            inquisition.sdlc.compliance_verdicts.len(),
        );
    }
    Ok(())
}

fn run_intake_command(
    cli: &Cli,
    repo: &Path,
    action: &IntakeCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        IntakeCommand::Preview {
            provider,
            file,
            actual_repo,
            rule_version,
            event_id,
            event_kind,
            source_revision,
            scope,
            project,
        } => {
            let raw_text = fs::read_to_string(file)?;
            let raw_val: Value = serde_json::from_str(&raw_text)?;
            let observed_at = raw_val
                .get("observed_at")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(now_iso8601);
            let resolved_event_id = event_id
                .clone()
                .or_else(|| {
                    raw_val
                        .get("event_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "evt-preview-1".to_string());
            let kind = ExternalEventKind::parse(event_kind);
            let mut signal = if let Some(prov) = TicketProviderKind::parse(provider) {
                let mut cfg = TicketAdapterConfig::default();
                if let Some(p) = project {
                    cfg = cfg.with_project_or_repo(p);
                }
                let adapter = adapter_for_provider(prov, cfg);
                let env = adapter.normalize_payload(&raw_val)?;
                let event_repo = raw_val
                    .pointer("/repository/full_name")
                    .or_else(|| raw_val.pointer("/project/path_with_namespace"))
                    .or_else(|| raw_val.get("repo"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| project.clone())
                    .unwrap_or_default();
                let mut ev = ExternalSignalEvent::from_intent_envelope(
                    resolved_event_id,
                    event_repo,
                    rule_version,
                    observed_at,
                    &env,
                );
                ev.event_kind = kind;
                ev.recompute_payload_sha256();
                ev
            } else {
                let event_repo = raw_val
                    .get("repo")
                    .or_else(|| raw_val.pointer("/repository/full_name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let external_uri = raw_val
                    .get("external_uri")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let title = raw_val
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let body = raw_val
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                ExternalSignalEvent::new(
                    provider,
                    resolved_event_id,
                    kind,
                    event_repo,
                    rule_version,
                    external_uri,
                    title,
                    body,
                    observed_at,
                )
            };
            if let Some(rev) = source_revision.clone().or_else(|| {
                raw_val
                    .get("source_revision")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            }) {
                signal = signal.with_source_revision(rev);
            }
            if let Some(sc) = scope.clone().or_else(|| {
                raw_val
                    .get("requested_scope")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            }) {
                signal = signal.with_requested_scope(sc);
            }
            if let Some(reported) = raw_val
                .get("source_reported_status")
                .and_then(Value::as_str)
            {
                signal = signal.with_source_reported_status(reported);
            }
            let previewer = CandidateMappingPreviewer::default();
            let preview = previewer.preview(actual_repo, &signal);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&preview)?);
            } else {
                println!(
                    "Candidate Mapping Preview [{}]: {} (actual_repo={} event_repo={} rule={} scope={})",
                    preview.disposition.as_str(),
                    preview.external_uri,
                    preview.actual_repo,
                    preview.event_repo,
                    preview.applicable_rule_version,
                    preview.scope,
                );
                println!(
                    "created_work={} modified_external_system={} grants_authority={}",
                    preview.created_work,
                    preview.modified_external_system,
                    preview.grants_authority,
                );
            }
            Ok(())
        }
        IntakeCommand::Normalize {
            provider,
            file,
            prompt,
            title,
            project,
            sync_policy,
        } => {
            let envelope = load_and_normalize_envelope(
                provider,
                file.as_deref(),
                prompt.as_deref(),
                title.as_deref(),
                project.as_deref(),
                sync_policy,
                None,
                false,
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&envelope)?);
            } else {
                println!(
                    "Normalized [{}]: {} ({})",
                    envelope.provider.label(),
                    envelope.external_intent_uri,
                    envelope.title
                );
                println!("Operation ID: {}", envelope.deterministic_operation_id());
                println!("Prompt SHA-256: {}", envelope.intent_prompt_sha256);
            }
            Ok(())
        }
        IntakeCommand::Submit {
            provider,
            file,
            prompt,
            title,
            project,
            sync_policy,
            dry_run,
        } => {
            let envelope = load_and_normalize_envelope(
                provider,
                file.as_deref(),
                prompt.as_deref(),
                title.as_deref(),
                project.as_deref(),
                sync_policy,
                None,
                false,
            )?;
            let gate = DecapodEvalSafetyGate::new(cli.decapod_bin.clone());
            let mut pipeline = IntentIntakePipeline::new(&gate, cli.decapod_bin.clone());
            let receipt = pipeline.submit_envelope(repo, envelope, *dry_run)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else {
                println!(
                    "Intent intake [dry_run={} dedup={}]: {} (op={})",
                    receipt.dry_run,
                    receipt.deduplicated,
                    receipt.envelope.external_intent_uri,
                    receipt.operation_id
                );
                if let Some(todo) = receipt.authored_todo {
                    println!("Authored Decapod todo: {}", todo.id);
                    println!("Agent handoff: {}", todo.handoff_prompt);
                }
            }
            Ok(())
        }
        IntakeCommand::Mirror {
            provider,
            file,
            state,
            todo_id,
            agent_id,
            commit_sha,
            branch,
            tag,
            receipt_id,
            pr_url,
            reason_code,
            summary,
            project,
            base_url,
            dry_run,
            opt_in_live,
        } => {
            let prov = TicketProviderKind::parse(provider)
                .ok_or_else(|| format!("unknown ticket provider '{provider}'"))?;
            let raw_text = fs::read_to_string(file)?;
            let raw_val: Value = serde_json::from_str(&raw_text)?;
            let mut cfg = TicketAdapterConfig::default()
                .with_sync_policy(IntentSyncPolicy::MirrorVerifiedStatus);
            if let Some(p) = project {
                cfg = cfg.with_project_or_repo(p);
            }
            if let Some(b) = base_url {
                cfg = cfg.with_base_url(b);
            }
            cfg.opt_in_live_network = *opt_in_live;
            let adapter = adapter_for_provider(prov, cfg);

            let envelope: CanonicalIntentEnvelope =
                if raw_val.get("schema_version").and_then(Value::as_str)
                    == Some("decapod.intent.intake.v1")
                {
                    serde_json::from_value(raw_val)?
                } else {
                    adapter.normalize_payload(&raw_val)?
                };

            let now = now_iso8601();
            let transition = match state.trim().to_ascii_lowercase().as_str() {
                "claimed" => VerifiedStatusTransition::ClaimedByAgent {
                    todo_id: todo_id.clone(),
                    agent_id: agent_id
                        .clone()
                        .unwrap_or_else(|| "decapod-agent".to_string()),
                    workspace_branch: branch.clone(),
                    claimed_at: now,
                },
                "validated" => VerifiedStatusTransition::PrValidated {
                    todo_id: todo_id.clone(),
                    commit_sha: commit_sha.clone().unwrap_or_default(),
                    branch: branch.clone().unwrap_or_default(),
                    tag: tag.clone(),
                    validation_epoch: now,
                    receipt_id: receipt_id.clone().unwrap_or_default(),
                    pr_url: pr_url.clone(),
                },
                "merged" => VerifiedStatusTransition::Merged {
                    todo_id: todo_id.clone(),
                    commit_sha: commit_sha.clone().unwrap_or_default(),
                    branch: branch.clone().unwrap_or_default(),
                    tag: tag.clone(),
                    validation_epoch: now,
                    receipt_id: receipt_id.clone().unwrap_or_default(),
                    pr_url: pr_url.clone(),
                },
                "blocked" => VerifiedStatusTransition::BlockedHumanEscalation {
                    todo_id: todo_id.clone(),
                    reason_code: reason_code.clone().unwrap_or_default(),
                    summary: summary.clone().unwrap_or_default(),
                    commit_sha: commit_sha.clone(),
                    escalated_at: now,
                },
                other => {
                    return Err(format!(
                        "unknown mirror state '{other}'; expected claimed, validated, merged, or blocked"
                    )
                    .into());
                }
            };

            let receipt = adapter.mirror_status(
                &envelope,
                &transition,
                &MirrorOptions {
                    dry_run: *dry_run,
                    read_only: !*opt_in_live && !*dry_run,
                    ..MirrorOptions::default()
                },
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else {
                println!(
                    "Mirror [{} -> {}] applied={} dry_run={} skipped_policy={} skipped_dup={}",
                    receipt.external_intent_uri,
                    receipt.transition,
                    receipt.applied,
                    receipt.dry_run,
                    receipt.skipped_policy,
                    receipt.skipped_duplicate
                );
                println!("{}", receipt.detail);
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn load_and_normalize_envelope(
    provider: &str,
    file: Option<&Path>,
    prompt: Option<&str>,
    title: Option<&str>,
    project: Option<&str>,
    sync_policy: &str,
    base_url: Option<&str>,
    opt_in_live: bool,
) -> Result<CanonicalIntentEnvelope, Box<dyn std::error::Error>> {
    let prov = TicketProviderKind::parse(provider)
        .ok_or_else(|| format!("unknown ticket provider '{provider}'"))?;
    let policy = IntentSyncPolicy::parse(sync_policy)
        .ok_or_else(|| format!("unknown sync_policy '{sync_policy}'"))?;
    if prov == TicketProviderKind::Manual && file.is_none() {
        let manual = ManualIntentAdapter::new();
        let env = manual.from_prompt(title.unwrap_or(""), prompt.unwrap_or(""), None, None)?;
        return Ok(env);
    }
    let path = file.ok_or("missing --file <path> for ticket payload normalization")?;
    let raw_text = fs::read_to_string(path)?;
    let raw_val: Value = serde_json::from_str(&raw_text)?;
    let mut cfg = TicketAdapterConfig::default().with_sync_policy(policy);
    if let Some(p) = project {
        cfg = cfg.with_project_or_repo(p);
    }
    if let Some(b) = base_url {
        cfg = cfg.with_base_url(b);
    }
    cfg.opt_in_live_network = opt_in_live;
    let adapter = adapter_for_provider(prov, cfg);
    Ok(adapter.normalize_payload(&raw_val)?)
}

fn run_json_snapshot(cli: &Cli, repo: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let default_repo_id = canonical_repo_id(repo);
    let snapshot = if cli.fixture {
        let state = Reducer::new().reduce(fixtures::demo_events());
        let projections = state.projections();
        let inbox = state.attention_inbox();
        let selection_context = projections
            .first()
            .map(|p| p.to_selection_context(&default_repo_id));
        let inquisition = projections
            .iter()
            .filter_map(|p| p.inquisition.as_ref())
            .find(|inq| !inq.sdlc.signals.is_empty() || inq.unavailable_capability_count() == 0)
            .cloned()
            .or_else(|| projections.iter().find_map(|p| p.inquisition.clone()))
            .or_else(|| Some(fixtures::demo_inquisition_projection()));
        ProjectionSnapshot {
            schema_version: "amnion.projection.v1",
            amnion_version: env!("CARGO_PKG_VERSION"),
            repo: repo.to_string_lossy().into_owned(),
            source: "fixture/replay".to_string(),
            pincher_freshness: SourceFreshness::Fresh,
            decapod_freshness: SourceFreshness::Fresh,
            decapod_mode: DecapodSourceMode::CliRpc,
            projections,
            inbox,
            selection_context,
            inquisition,
            fleet_portfolio: Some(demo_fleet_portfolio()),
            pr_workbench: Some(demo_pr_workbench(&fixtures::demo_inquisition_projection())),
            warroom: Some(demo_warroom_state(&fixtures::demo_inquisition_projection())),
            scorecard: Some(demo_repo_scorecard()),
            diagnostics: state.diagnostics,
        }
    } else {
        let mut runtime = LiveRuntime::new(cli, repo.to_path_buf());
        let projections = runtime.refresh();
        let inbox = runtime.reducer.state().attention_inbox();
        let selection_context = projections
            .first()
            .map(|p| p.to_selection_context(&default_repo_id));
        let mut diagnostics = runtime.diagnostics.clone();
        diagnostics.extend(runtime.reducer.state().diagnostics.iter().cloned());
        let inquisition = runtime.latest_inquisition.clone();
        let fleet_portfolio = load_fleet_portfolio(cli, repo).ok().flatten();
        let pr_workbench = inquisition.as_ref().map(|inq| {
            PrReviewWorkbench::evaluate_live(
                repo,
                &default_repo_id,
                inq,
                cli.decapod_bin.as_deref(),
            )
        });
        let warroom = inquisition
            .as_ref()
            .map(|inq| IncidentWarRoomState::from_inquisition(&default_repo_id, inq));
        let scorecard = pr_workbench
            .as_ref()
            .map(|wb| wb.scorecard.clone())
            .or_else(|| {
                Some(RepoScorecardV1::evaluate_live(
                    repo,
                    &default_repo_id,
                    inquisition.as_ref(),
                    cli.decapod_bin.as_deref(),
                ))
            });
        ProjectionSnapshot {
            schema_version: "amnion.projection.v1",
            amnion_version: env!("CARGO_PKG_VERSION"),
            repo: runtime.repo.to_string_lossy().into_owned(),
            source: runtime.source_label(),
            pincher_freshness: runtime.pincher_freshness,
            decapod_freshness: runtime.decapod_freshness,
            decapod_mode: runtime.decapod_mode,
            projections,
            inbox,
            selection_context,
            inquisition,
            fleet_portfolio,
            pr_workbench,
            warroom,
            scorecard,
            diagnostics,
        }
    };
    println!("{}", serde_json::to_string_pretty(&snapshot)?);
    Ok(())
}

fn run_tui<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
    mut live_runtime: Option<&mut LiveRuntime>,
    router: &dyn ActionRouter,
    repo: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let refresh_interval = Duration::from_millis(1_000);
    let mut last_refresh = Instant::now();

    while !app.should_quit {
        terminal.draw(|frame| ui::draw(frame, app))?;

        if event::poll(Duration::from_millis(200))?
            && let Event::Key(key) = event::read()?
        {
            if let Some(runtime) = live_runtime.as_deref_mut() {
                app.handle_key_with_router_and_reducer(key, router, repo, &mut runtime.reducer);
            } else {
                app.handle_key_with_router(key, router, repo);
            }
        }

        if let Some(runtime) = live_runtime.as_deref_mut()
            && last_refresh.elapsed() >= refresh_interval
        {
            let now = now_iso8601();
            let expired = runtime.reducer.expire_timed_out_actions(&now);
            let projections = runtime.refresh();
            app.update_projections(projections);
            app.set_inquisition_override(runtime.latest_inquisition.clone());
            app.sync_ack_ledger(runtime.reducer.ack_ledger());
            if !expired.is_empty() {
                app.expire_timed_out_actions(&now);
            }
            app.set_source_metadata(
                runtime.source_label(),
                runtime.pincher_freshness.clone(),
                runtime.decapod_freshness.clone(),
            );
            app.reload_durable_decisions_readonly();
            last_refresh = Instant::now();
        }
    }
    Ok(())
}

fn load_fleet_portfolio(
    cli: &Cli,
    repo: &Path,
) -> Result<Option<FleetPortfolioProjection>, Box<dyn std::error::Error>> {
    if let Some(ref manifest_path) = cli.group {
        let manifest = GroupManifestV1::load_from_path(manifest_path)?;
        let group = GroupConvergenceProjection::from_manifest_and_rpcs(
            manifest,
            cli.decapod_bin.as_deref(),
            repo,
        );
        return Ok(Some(FleetPortfolioProjection::from_group(group)));
    }
    if let Some(ref scan_dir) = cli.scan {
        let group = GroupConvergenceProjection::from_scan_dir(scan_dir, cli.decapod_bin.as_deref());
        return Ok(Some(FleetPortfolioProjection::from_group(group)));
    }
    Ok(None)
}

fn run_fleet_command(cli: &Cli, repo: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let fleet = if cli.fixture {
        demo_fleet_portfolio()
    } else if let Some(loaded) = load_fleet_portfolio(cli, repo)? {
        loaded
    } else {
        let group = GroupConvergenceProjection::from_scan_dir(repo, cli.decapod_bin.as_deref());
        FleetPortfolioProjection::from_group(group)
    };

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&fleet)?);
    } else {
        println!(
            "Fleet Portfolio: {} ({}) | repos={} drift={} unobs={} disputes={} handoffs={} approvals={} | atomic_global_snapshot={}",
            fleet.group.group_name,
            fleet.group.group_id,
            fleet.group.repos.len(),
            fleet.group.drifted_edge_count,
            fleet.group.unobserved_repo_count,
            fleet.disputes.len(),
            fleet.handoffs.len(),
            fleet.delivery_approvals.len(),
            fleet.group.atomic_global_snapshot,
        );
        for m in &fleet.group.repos {
            let wm = m
                .watermark
                .as_ref()
                .map(|w| format!("{}@{}", w.branch, w.short_sha()))
                .unwrap_or_else(|| "unobserved".to_string());
            println!("  - [{}] {} ({wm})", m.role, m.canonical_repo);
        }
    }
    Ok(())
}

fn run_review_command(
    cli: &Cli,
    repo: &Path,
    simulate: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let wb = if cli.fixture {
        demo_pr_workbench(&fixtures::demo_inquisition_projection())
    } else {
        let mut cfg = DecapodEnrichmentConfig::for_repo(repo);
        if let Some(bin) = &cli.decapod_bin {
            cfg = cfg.with_decapod_bin(bin);
        }
        let inq = DecapodEnrichmentAdapter::new(cfg).enrich_inquisition(None);
        PrReviewWorkbench::evaluate_live(
            repo,
            &canonical_repo_id(repo),
            &inq,
            cli.decapod_bin.as_deref(),
        )
    };

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&wb)?);
    } else {
        println!(
            "PR Review Workbench: {} ({} -> {}) | readiness={} | scorecard={}",
            wb.diff.proposed_title,
            wb.diff.included_branch,
            wb.diff.target_base_branch,
            wb.diff.readiness_verdict,
            wb.scorecard.tier.text_badge(),
        );
        if simulate || !wb.simulation.preconditions.is_empty() {
            println!(
                "Pre-Merge Simulation: {} ({}, authoritative={}, grants_current_readiness={})",
                wb.simulation.overall_estimate.text_badge(),
                wb.simulation.classification,
                wb.simulation.authoritative,
                wb.simulation.grants_current_readiness,
            );
            for pre in &wb.simulation.preconditions {
                println!(
                    "  {} {}: {}",
                    pre.verdict.text_badge(),
                    pre.label,
                    pre.detail
                );
            }
        }
    }
    Ok(())
}

fn run_warroom_command(
    cli: &Cli,
    repo: &Path,
    capture_postmortem: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let wr = if cli.fixture {
        demo_warroom_state(&fixtures::demo_inquisition_projection())
    } else {
        let mut cfg = DecapodEnrichmentConfig::for_repo(repo);
        if let Some(bin) = &cli.decapod_bin {
            cfg = cfg.with_decapod_bin(bin);
        }
        let inq = DecapodEnrichmentAdapter::new(cfg).enrich_inquisition(None);
        IncidentWarRoomState::from_inquisition(canonical_repo_id(repo), &inq)
    };

    if capture_postmortem {
        let plan = wr.to_postmortem_hardening_plan(None)?;
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            println!(
                "PostmortemHardeningPlan ({}): {} | op={}",
                plan.postmortem_id,
                plan.remediation_todo.title,
                plan.remediation_todo.operation_id.as_deref().unwrap_or("-"),
            );
        }
        return Ok(());
    }

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&wr)?);
    } else {
        println!(
            "War-Room {} {} | timeline={} lineage={} mitigations={} notes={}",
            wr.severity.text_badge(),
            wr.title,
            wr.timeline.len(),
            wr.deployment_lineage.len(),
            wr.mitigations.len(),
            wr.live_postmortem_notes.len(),
        );
    }
    Ok(())
}

fn run_scorecard_command(cli: &Cli, repo: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if cli.group.is_some() || cli.scan.is_some() {
        let rollup = if cli.fixture {
            demo_group_scorecard()
        } else if let Some(fleet) = load_fleet_portfolio(cli, repo)? {
            GroupScorecardRollup::evaluate_group_live(&fleet.group, cli.decapod_bin.as_deref())
        } else {
            demo_group_scorecard()
        };
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&rollup)?);
        } else {
            println!(
                "Group Scorecard: {} {} (repos={}, unobserved_repos={})",
                rollup.group_name,
                rollup.effective_group_tier.text_badge(),
                rollup.repo_scorecards.len(),
                rollup.unobserved_repo_count,
            );
            for card in &rollup.repo_scorecards {
                println!(
                    "  - {} {} pass={} fail={} stale={} unobs={}",
                    card.tier.text_badge(),
                    card.repo_id,
                    card.pass_dimension_count,
                    card.fail_dimension_count,
                    card.stale_dimension_count,
                    card.unobserved_dimension_count,
                );
            }
        }
        return Ok(());
    }

    let card = if cli.fixture {
        demo_repo_scorecard()
    } else {
        let mut cfg = DecapodEnrichmentConfig::for_repo(repo);
        if let Some(bin) = &cli.decapod_bin {
            cfg = cfg.with_decapod_bin(bin);
        }
        let inq = DecapodEnrichmentAdapter::new(cfg).enrich_inquisition(None);
        RepoScorecardV1::evaluate_live(
            repo,
            &canonical_repo_id(repo),
            Some(&inq),
            cli.decapod_bin.as_deref(),
        )
    };
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&card)?);
    } else {
        println!(
            "Maturity Scorecard: {} {} | pass={} fail={} stale={} unobs={} | grants_current_readiness={}",
            card.repo_id,
            card.tier.text_badge(),
            card.pass_dimension_count,
            card.fail_dimension_count,
            card.stale_dimension_count,
            card.unobserved_dimension_count,
            card.grants_current_readiness,
        );
        for dim in &card.dimensions {
            println!(
                "  {} {:<24} {}",
                dim.verdict.text_badge(),
                dim.label,
                dim.denominator_display()
            );
        }
    }
    Ok(())
}

fn load_decision_store(
    cli: &Cli,
    decisions_file: Option<&Path>,
) -> Result<DurableDecisionStore, Box<dyn std::error::Error>> {
    if let Some(path) = decisions_file {
        return Ok(DurableDecisionStore::load_from_path(path)?);
    }
    if cli.fixture {
        Ok(demo_durable_decision_store())
    } else {
        Ok(DurableDecisionStore::new())
    }
}

fn run_digest_command(
    cli: &Cli,
    repo: &Path,
    cursor: Option<&str>,
    decisions_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let default_repo_id = canonical_repo_id(repo);
    let (repo_id, projections, observed_at) = if cli.fixture {
        let state = Reducer::new().reduce(fixtures::demo_events());
        (
            "repo:amnion-fixture".to_string(),
            state.projections(),
            "2026-12-24T18:10:00Z".to_string(),
        )
    } else {
        let mut runtime = LiveRuntime::new(cli, repo.to_path_buf());
        let projections = runtime.refresh();
        (default_repo_id, projections, now_iso8601())
    };

    let decisions = load_decision_store(cli, decisions_file)?;
    let effective_cursor = if cursor.is_none() && cli.fixture {
        Some("cursor:fixture")
    } else {
        cursor
    };
    let pinned = pinned_cursor_from_projections(
        effective_cursor,
        &repo_id,
        &projections,
        Some(&observed_at),
    );
    let digest = ReturnToWorkDigest::from_canonical_receipts(
        pinned,
        &projections,
        &decisions,
        &observed_at,
    )?;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&digest)?);
    } else {
        println!("{}", render_terminal_digest(&digest));
    }
    Ok(())
}

fn default_cli_actor() -> String {
    std::env::var("AMNION_ACTOR")
        .or_else(|_| std::env::var("USER"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.contains(':') {
                s
            } else {
                format!("human:{s}")
            }
        })
        .unwrap_or_else(|| "human:operator".to_string())
}

fn parse_decision_response_kind(
    kind: &str,
    revised_scope: Option<&str>,
) -> Result<HumanDecisionResponseKind, Box<dyn std::error::Error>> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "approve" => Ok(HumanDecisionResponseKind::Approve),
        "deny" => Ok(HumanDecisionResponseKind::Deny),
        "revise_scope" | "revise-scope" => {
            let scope = revised_scope
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("missing --revised-scope <scope> for --kind revise_scope")?;
            Ok(HumanDecisionResponseKind::ReviseScope {
                revised_scope: scope.to_string(),
            })
        }
        other => Err(format!(
            "unknown decision response kind '{other}'; expected approve, deny, or revise_scope"
        )
        .into()),
    }
}

fn load_handoff_summary_opt(
    cli: &Cli,
    path: Option<&Path>,
    operation: &str,
    decision_id: &str,
    now: &str,
) -> Result<Option<HandoffEnvelopeV2>, Box<dyn std::error::Error>> {
    let Some(p) = path else {
        return Ok(None);
    };
    let res = fs::read_to_string(p)
        .map_err(|err| {
            format!(
                "failed to read reconstructed handoff summary '{}': {err}",
                p.display()
            )
        })
        .and_then(|raw| {
            HandoffEnvelopeV2::parse_and_validate_interop(&raw).map_err(|err| {
                format!(
                    "reconstructed handoff summary '{}' failed validation: {err}",
                    p.display()
                )
            })
        });
    match res {
        Ok(env) => Ok(Some(env)),
        Err(reason) => {
            if cli.json {
                let payload = serde_json::json!({
                    "schema_version": amnion::unattended_intake::LIVE_DECISION_ACTION_SCHEMA_V1,
                    "operation": operation,
                    "admitted": false,
                    "action_taken": "none",
                    "decision_id": decision_id,
                    "context_source": "reconstructed_handoff_summary",
                    "reconstructed_context_grants_authority": false,
                    "reconstructed_context_transfers_lease": false,
                    "grants_decapod_authority": false,
                    "forges_verified_state": false,
                    "open_checks_retained": true,
                    "open_checks": [],
                    "native_resume_possible": false,
                    "fresh_reanchor_possible": false,
                    "native_resume_status": "not_possible",
                    "native_resume_reason": "Reconstructed handoff summary failed validation; native resume is blocked.",
                    "failure_kind": {
                        "kind": "invalid_handoff_summary",
                        "reason": reason,
                    },
                    "diagnostic": reason,
                    "observed_at": now,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
                return Err(Box::new(ReportedJsonError));
            }
            Err(reason.into())
        }
    }
}

fn emit_live_decision_action_report(
    cli: &Cli,
    report: &amnion::unattended_intake::LiveDecisionActionReport,
) -> Result<(), Box<dyn std::error::Error>> {
    if cli.json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else if report.admitted {
        println!("{}", render_live_decision_action_report(report));
    } else {
        eprintln!("{}", render_live_decision_action_report(report));
    }
    if report.admitted {
        Ok(())
    } else {
        Err(Box::new(ReportedJsonError))
    }
}

fn run_decisions_list(
    cli: &Cli,
    decisions_file: Option<&Path>,
    repo_id: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let decisions = load_decision_store(cli, decisions_file)?;
    let now = if cli.fixture && decisions_file.is_none() {
        "2026-12-24T18:10:00Z".to_string()
    } else {
        now_iso8601()
    };
    let outstanding = decisions.retrieve_outstanding(repo_id, &now);
    if cli.json {
        let payload = serde_json::json!({
            "schema_version": DURABLE_HUMAN_DECISION_SCHEMA_V1,
            "observed_at": now,
            "count": outstanding.len(),
            "grants_authority": false,
            "decisions": outstanding,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "Durable Outstanding Human Decisions ({}) [AUTH:NONE]",
            outstanding.len()
        );
        if outstanding.is_empty() {
            println!("  (none)");
        } else {
            for dec in &outstanding {
                println!(
                    "  - [DEC:HUMAN] {} (r{}) repo={} task={} rev={} scope={} auth={} exp={}",
                    dec.decision_id,
                    dec.decision_revision,
                    dec.subject.repo_id,
                    dec.subject.task_id,
                    dec.subject.subject_rev,
                    dec.scope,
                    dec.authority,
                    dec.expires_at,
                );
                println!("    Question: {}", dec.question);
                println!("    Consequence: {}", dec.consequence);
                println!(
                    "    Continuation: {} ({})",
                    dec.continuation.admissible_action, dec.continuation.next_step_summary
                );
            }
        }
    }
    Ok(())
}

fn run_decisions_command(
    cli: &Cli,
    repo: &Path,
    decisions_file: Option<&Path>,
    repo_id: Option<&str>,
    action: Option<&DecisionCommand>,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        None => run_decisions_list(cli, decisions_file, repo_id),
        Some(DecisionCommand::List { repo_id: list_repo }) => {
            run_decisions_list(cli, decisions_file, list_repo.as_deref().or(repo_id))
        }
        Some(DecisionCommand::Respond {
            decision_id,
            response_id,
            decision_revision,
            actor,
            kind,
            revised_scope,
            rationale,
            grant_id,
            grant_inactive,
            repo_id: resp_repo,
            task_id,
            subject_rev,
            expected_generation,
            handoff_file,
            open_check,
            now,
            admit_resume,
        }) => {
            let path = decisions_file.ok_or(
                "missing --decisions-file <path> required for locked durable decision response",
            )?;
            let parsed_kind = parse_decision_response_kind(kind, revised_scope.as_deref())?;
            let now_str = now.clone().unwrap_or_else(now_iso8601);
            let op_name = if *admit_resume {
                "respond_and_resume"
            } else {
                "respond"
            };
            let handoff = load_handoff_summary_opt(
                cli,
                handoff_file.as_deref(),
                op_name,
                decision_id,
                &now_str,
            )?;
            let actor_str = actor.clone().unwrap_or_else(default_cli_actor);
            let report = respond_to_durable_decision_live(LiveDecisionRespondRequest {
                decisions_path: path,
                repo_root: repo,
                decapod_bin: cli.decapod_bin.as_deref(),
                decision_id,
                response_id: response_id.as_deref(),
                decision_revision: *decision_revision,
                repo_id: resp_repo.as_deref().or(repo_id),
                task_id: task_id.as_deref(),
                subject_rev: subject_rev.as_deref(),
                actor: &actor_str,
                grant_id: grant_id.as_deref(),
                grant_active: !*grant_inactive,
                kind: parsed_kind,
                rationale,
                expected_task_generation: *expected_generation,
                handoff_summary: handoff.as_ref(),
                open_checks: open_check,
                now: &now_str,
                admit_resume: *admit_resume,
            });
            emit_live_decision_action_report(cli, &report)
        }
        Some(DecisionCommand::Resume {
            decision_id,
            repo_id: resume_repo,
            task_id,
            subject_rev,
            grant_id,
            grant_inactive,
            expected_generation,
            handoff_file,
            open_check,
            now,
            check_only,
        }) => {
            let path = decisions_file.ok_or(
                "missing --decisions-file <path> required for durable decision resume admission",
            )?;
            let now_str = now.clone().unwrap_or_else(now_iso8601);
            let op_name = if *check_only {
                "resume_check"
            } else {
                "resume"
            };
            let handoff = load_handoff_summary_opt(
                cli,
                handoff_file.as_deref(),
                op_name,
                decision_id,
                &now_str,
            )?;
            let req = LiveDecisionResumeRequest {
                decisions_path: path,
                repo_root: repo,
                decapod_bin: cli.decapod_bin.as_deref(),
                decision_id,
                repo_id: resume_repo.as_deref().or(repo_id),
                task_id: task_id.as_deref(),
                subject_rev: subject_rev.as_deref(),
                grant_id: grant_id.as_deref(),
                grant_active: !*grant_inactive,
                expected_task_generation: *expected_generation,
                handoff_summary: handoff.as_ref(),
                open_checks: open_check,
                now: &now_str,
            };
            let report = if *check_only {
                check_durable_decision_resume_readonly(req)
            } else {
                admit_durable_decision_resume_live(req)
            };
            emit_live_decision_action_report(cli, &report)
        }
    }
}

fn build_pincher_client(cli: &Cli) -> Result<PincherClient, Box<dyn std::error::Error>> {
    let url = cli
        .pincher_url
        .clone()
        .or_else(|| std::env::var("PINCHER_URL").ok())
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .ok_or("missing --pincher-url <url> (or PINCHER_URL) required for Pincher pass-through")?;
    let mut client = PincherClient::new(url, None).with_local_only(cli.local_only);
    if let Some(connect_ms) = cli.http_connect_timeout_ms {
        client = client.with_connect_timeout_ms(connect_ms);
    }
    if let Some(read_ms) = cli.http_read_timeout_ms {
        client = client.with_read_timeout_ms(read_ms);
    }
    Ok(client)
}

#[derive(Debug, Serialize)]
struct ModelCompatibilityNotice {
    model_id: String,
    incompatible_modalities: Vec<String>,
    reason: String,
}

#[derive(Debug, Serialize)]
struct ModelsCliOutput {
    schema_version: &'static str,
    local_only: bool,
    provider: Option<String>,
    active_model: Option<String>,
    active_reasoning_effort: Option<String>,
    config_revision: Option<String>,
    source: Option<String>,
    models: Vec<ModelCatalogEntry>,
    incompatible_conversational_models: Vec<ModelCompatibilityNotice>,
}

#[derive(Debug, Serialize)]
struct ProviderCliOutput {
    schema_version: &'static str,
    operation: &'static str,
    local_only: bool,
    status: ProviderStatusSnapshot,
    incompatible_modalities: Vec<String>,
}

fn run_models_command(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let client = build_pincher_client(cli)?;
    let catalog = match client.fetch_models() {
        Ok(cat) => cat,
        Err(err) => {
            if cli.json {
                let payload = serde_json::json!({
                    "schema_version": "amnion.models.error.v1",
                    "local_only": cli.local_only,
                    "disposition": err.disposition().map(|d| d.as_str()),
                    "error": err.to_string(),
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
                return Err(Box::new(ReportedJsonError));
            }
            return Err(err.into());
        }
    };

    let incompatible_conversational_models: Vec<ModelCompatibilityNotice> = catalog
        .models
        .iter()
        .filter_map(|entry| {
            let mods = entry.incompatible_conversational_modalities();
            if mods.is_empty() {
                None
            } else {
                Some(ModelCompatibilityNotice {
                    model_id: entry.id.clone(),
                    reason: format!(
                        "Model '{}' advertises non-conversational modalities ({}); conversational runs require text_generation",
                        entry.id,
                        mods.join(", ")
                    ),
                    incompatible_modalities: mods,
                })
            }
        })
        .collect();

    if cli.json {
        let out = ModelsCliOutput {
            schema_version: "amnion.models.v1",
            local_only: cli.local_only,
            provider: catalog.provider,
            active_model: catalog.active_model,
            active_reasoning_effort: catalog.active_reasoning_effort,
            config_revision: catalog.config_revision,
            source: catalog.source,
            models: catalog.models,
            incompatible_conversational_models,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Pincher Models (provider={}, active={}, local_only={})",
            catalog.provider.as_deref().unwrap_or("unconfigured"),
            catalog.active_model.as_deref().unwrap_or("none"),
            cli.local_only
        );
        for m in &catalog.models {
            let mut details = Vec::new();
            if let Some(ref v) = m.model_version {
                details.push(format!("version={v}"));
            }
            if let Some(ref d) = m.model_digest {
                details.push(format!("digest={d}"));
            }
            if let Some(ref bk) = m.backend_kind {
                details.push(format!("backend={bk}"));
            }
            if let Some(ref scope) = m.egress_scope {
                details.push(format!("egress={scope}"));
            }
            if let Some(ctx) = m.context_window {
                details.push(format!("ctx={ctx}"));
            }
            if let Some(tools) = m.supports_tools {
                details.push(format!("tools={tools}"));
            }
            if !m.modalities.is_empty() {
                details.push(format!("modalities={}", m.modalities.join(",")));
            }
            let warn = if !m.incompatible_conversational_modalities().is_empty() {
                " [NON-CONVERSATIONAL]"
            } else {
                ""
            };
            println!("  - {} ({}){warn}", m.id, details.join(" "));
        }
    }
    Ok(())
}

fn run_provider_command(
    cli: &Cli,
    action: &ProviderCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = build_pincher_client(cli)?;
    let (operation, result) = match action {
        ProviderCommand::Status => ("status", client.fetch_provider_status()),
        ProviderCommand::Select {
            provider,
            model,
            base_url,
            reasoning_effort,
            egress_scope,
            persist,
        } => {
            let effective_egress = match egress_scope.as_deref().map(str::trim) {
                Some(scope) if !scope.is_empty() => Some(scope.to_string()),
                _ if cli.local_only => Some("local_only".to_string()),
                _ => None,
            };
            let req = ProviderUpdateRequest {
                provider_name: Some(provider.clone()),
                base_url: base_url.clone(),
                model: Some(model.clone()),
                reasoning_effort: reasoning_effort.clone(),
                api_key: None,
                egress_scope: effective_egress,
                persist: *persist,
            };
            ("select", client.update_provider(&req))
        }
    };

    let status = match result {
        Ok(s) => s,
        Err(err) => {
            if cli.json {
                let payload = serde_json::json!({
                    "schema_version": "amnion.provider.error.v1",
                    "operation": operation,
                    "local_only": cli.local_only,
                    "disposition": err.disposition().map(|d| d.as_str()),
                    "error": err.to_string(),
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
                return Err(Box::new(ReportedJsonError));
            }
            return Err(err.into());
        }
    };

    let incompatible_modalities =
        amnion::events::incompatible_conversational_modalities(&status.modalities);

    if cli.json {
        let out = ProviderCliOutput {
            schema_version: "amnion.provider.v1",
            operation,
            local_only: cli.local_only,
            status,
            incompatible_modalities,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Pincher Provider [{operation}]: provider={} model={} egress={} endpoint={} configured={}",
            status.provider_name,
            status.model,
            status.egress_scope.as_deref().unwrap_or("unspecified"),
            status.endpoint_host.as_deref().unwrap_or("-"),
            status.configured
        );
        if let Some(ref v) = status.model_version {
            println!("  version={v}");
        }
        if let Some(ref d) = status.model_digest {
            println!("  digest={d}");
        }
        if !incompatible_modalities.is_empty() {
            println!(
                "  Warning: non-conversational modalities ({}); conversational runs require text_generation",
                incompatible_modalities.join(", ")
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_help_uses_molecular_styles_and_renders_calm_plain_text_without_ansi() {
        Cli::command().debug_assert();
        let mut cmd = Cli::command();
        cmd.build();
        let help = cmd.render_long_help().to_string();
        assert!(
            !help.contains('\x1b'),
            "plain render_long_help must not leak raw ANSI escapes: {help}"
        );
        assert!(help.contains("Calm terminal projection client"));
        assert!(help.contains("Quick Start:"));
        assert!(help.contains("Authority Boundary:"));
        assert!(help.contains("--monochrome"));
        assert!(help.contains("NO_COLOR"));
        assert!(help.contains("--decisions-file"));
    }
}
