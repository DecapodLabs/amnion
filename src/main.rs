use amnion::actions::{ActionRouter, PincherActionRouter, ReadOnlyActionRouter};
use amnion::app::{App, UiPreferences};
use amnion::decapod_enrichment::{
    DecapodEnrichmentAdapter, DecapodEnrichmentConfig, DecapodSourceMode,
};
use amnion::events::{SelectionContext, SourceFreshness, now_iso8601};
use amnion::pincher_adapter::{PincherSourceAdapter, PincherSourceConfig, canonical_repo_id};
use amnion::projection::{AttentionInbox, IntentProjection, Reducer};
use amnion::{fixtures, ui};
use clap::Parser;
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
    #[arg(long)]
    repo: Option<PathBuf>,

    /// Path to the Pincher CLI binary
    #[arg(long)]
    pincher_bin: Option<PathBuf>,

    /// Base URL of a running `pincher serve` HTTP endpoint
    #[arg(long)]
    pincher_url: Option<String>,

    /// Directory containing persisted `pincher.host.v1` JSONL event files
    #[arg(long)]
    events_dir: Option<PathBuf>,

    /// Path to the Decapod CLI binary for read-only authoritative enrichment
    #[arg(long)]
    decapod_bin: Option<PathBuf>,

    /// Use deterministic local fixture scenarios instead of live Pincher/Decapod sources
    #[arg(long)]
    fixture: bool,

    /// Disable colors (also honored automatically when NO_COLOR is set)
    #[arg(long)]
    monochrome: bool,

    /// Output the reconciled projection snapshot as JSON and exit
    #[arg(long)]
    json: bool,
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
