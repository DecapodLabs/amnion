use amnion::actions::{ActionReceipt, ActionRouter, PincherActionRouter, ReadOnlyActionRouter};
use amnion::app::{App, UiPreferences};
use amnion::decapod_enrichment::{
    DecapodEnrichmentAdapter, DecapodEnrichmentConfig, DecapodSourceMode,
};
use amnion::decapod_todo::{
    DecapodBackendPosture, DecapodTodoDraft, DecapodTodoRecord, author_decapod_todo,
    detect_repo_backend, list_decapod_todos_with_status,
};
use amnion::events::{SelectionContext, SourceFreshness, now_iso8601};
use amnion::pincher_adapter::{PincherSourceAdapter, PincherSourceConfig, canonical_repo_id};
use amnion::projection::{AttentionInbox, IntentProjection, Reducer};
use amnion::{fixtures, ui};
use clap::{Parser, Subcommand};
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use serde::Serialize;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Parser)]
#[command(
    name = "amnion",
    version,
    about = "A calm terminal projection client for governed agent work"
)]
struct Cli {
    /// Repository path to inspect (defaults to current working directory)
    #[arg(long, global = true)]
    repo: Option<PathBuf>,

    /// Path to the Pincher CLI binary
    #[arg(long, global = true)]
    pincher_bin: Option<PathBuf>,

    /// Base URL of a running `pincher serve` HTTP endpoint
    #[arg(long, global = true)]
    pincher_url: Option<String>,

    /// Directory containing persisted `pincher.host.v1` JSONL event files
    #[arg(long)]
    events_dir: Option<PathBuf>,

    /// Path to the Decapod CLI binary
    #[arg(long, global = true)]
    decapod_bin: Option<PathBuf>,

    /// Use deterministic local fixture scenarios instead of live Pincher/Decapod sources
    #[arg(long)]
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let repo = cli
        .repo
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    if let Some(Commands::Todo { action }) = &cli.command {
        return run_todo_command(&cli, &repo, action);
    }

    if cli.json {
        return run_json_snapshot(&cli, &repo);
    }

    let monochrome = cli.monochrome || std::env::var_os("NO_COLOR").is_some();

    let (mut app, mut live_runtime, router): (App, Option<LiveRuntime>, Box<dyn ActionRouter>) =
        if cli.fixture {
            let state = Reducer::new().reduce(fixtures::demo_events());
            let mut app = App::new(state.projections());
            app.set_source_metadata(
                "fixture/replay",
                SourceFreshness::Fresh,
                SourceFreshness::Fresh,
            );
            (app, None, Box::new(ReadOnlyActionRouter::fixture()))
        } else {
            let mut runtime = LiveRuntime::new(&cli, repo.clone());
            let projections = runtime.refresh();
            let mut app = App::new(projections);
            app.set_default_repo_id(canonical_repo_id(&repo));
            app.set_decapod_config(detect_repo_backend(&repo), cli.decapod_bin.clone());
            app.set_source_metadata(
                runtime.source_label(),
                runtime.pincher_freshness.clone(),
                runtime.decapod_freshness.clone(),
            );
            let router =
                PincherActionRouter::new(cli.pincher_bin.clone(), cli.pincher_url.clone(), None);
            (app, Some(runtime), Box::new(router))
        };

    app.set_monochrome(monochrome);

    let prefs_path = UiPreferences::default_path();
    if let Some(ref path) = prefs_path
        && let Some(prefs) = UiPreferences::load_from(path)
    {
        app.apply_preferences(&prefs);
    }

    enable_raw_mode()?;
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
                        let router = PincherActionRouter::new(
                            cli.pincher_bin.clone(),
                            cli.pincher_url.clone(),
                            None,
                        );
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
                    }
                    Err(Box::new(err))
                }
            }
        }
    }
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
            app.sync_ack_ledger(runtime.reducer.ack_ledger());
            if !expired.is_empty() {
                app.expire_timed_out_actions(&now);
            }
            app.set_source_metadata(
                runtime.source_label(),
                runtime.pincher_freshness.clone(),
                runtime.decapod_freshness.clone(),
            );
            last_refresh = Instant::now();
        }
    }
    Ok(())
}
