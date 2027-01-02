use crate::events::{
    ProviderErrorDisposition, SourceEvent, SourceFreshness, SourceType,
    contains_sensitive_material, incompatible_conversational_modalities, now_iso8601,
    now_unix_seconds, parse_iso8601_unix_seconds, redact_secrets,
};
use crate::orchestration::{
    ConciseLifecycleState, HarnessRoute, LIFECYCLE_CARD_SCHEMA_V1, LifecycleCard,
    OrchestrationEnvelope, UsageBudgetPosture,
};
use crate::sources::{EventSourceAdapter, SourceError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use thiserror::Error;

const MAX_SEEN_EVENT_IDS: usize = 16_384;
const DEFAULT_STALE_AFTER_SECONDS: u64 = 300;
const DEFAULT_HTTP_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_HTTP_CONNECT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_HTTP_READ_TIMEOUT_MS: u64 = 60_000;

/// Known hosted-only cloud provider identifiers that must not be selected in
/// `--local-only` mode without an explicit loopback endpoint override.
const HOSTED_ONLY_PROVIDERS: [&str; 16] = [
    "nvidia",
    "openai",
    "anthropic",
    "openrouter",
    "google",
    "gemini",
    "bedrock",
    "azure",
    "vertex",
    "groq",
    "together",
    "fireworks",
    "cohere",
    "mistral",
    "deepseek",
    "xai",
];

/// Returns true iff `raw_url` is an `http://` or `https://` URL targeting a
/// strict loopback host (`localhost`, `127.0.0.0/8`, or `[::1]`) with no
/// `@` userinfo authority spoofing.
pub fn is_loopback_url(raw_url: &str) -> bool {
    validate_loopback_url(raw_url).is_ok()
}

/// Validates that `raw_url` strictly targets a loopback endpoint (`localhost`,
/// `127.0.0.0/8`, or `[::1]`). Fails closed on all non-loopback hosts, unknown
/// schemes, empty URLs, or `@` userinfo spoofing.
pub fn validate_loopback_url(raw_url: &str) -> Result<String, PincherClientError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(PincherClientError::InvalidInput(
            "local-only endpoint URL must be non-empty".to_string(),
        ));
    }
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .ok_or_else(|| {
            PincherClientError::InvalidInput(format!(
                "LOCAL_ONLY_REJECTED: unsupported scheme in '{trimmed}' (only http/https loopback URLs are allowed)"
            ))
        })?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim();
    if authority.is_empty() {
        return Err(PincherClientError::InvalidInput(format!(
            "LOCAL_ONLY_REJECTED: missing host in '{trimmed}'"
        )));
    }
    if authority.contains('@') {
        return Err(PincherClientError::InvalidInput(format!(
            "LOCAL_ONLY_REJECTED: userinfo '@' is forbidden in local-only URL '{trimmed}'"
        )));
    }

    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed.find(']').ok_or_else(|| {
            PincherClientError::InvalidInput(format!(
                "LOCAL_ONLY_REJECTED: malformed IPv6 host in '{trimmed}'"
            ))
        })?;
        let after = &bracketed[end + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            return Err(PincherClientError::InvalidInput(format!(
                "LOCAL_ONLY_REJECTED: malformed authority in '{trimmed}'"
            )));
        }
        &bracketed[..end]
    } else {
        authority.split(':').next().unwrap_or_default()
    };

    let host_clean = host.trim();
    if host_clean.is_empty() {
        return Err(PincherClientError::InvalidInput(format!(
            "LOCAL_ONLY_REJECTED: empty host in '{trimmed}'"
        )));
    }

    let is_loopback = if host_clean.eq_ignore_ascii_case("localhost") {
        true
    } else if let Ok(ip) = host_clean.parse::<IpAddr>() {
        ip.is_loopback()
    } else {
        false
    };

    if !is_loopback {
        return Err(PincherClientError::InvalidInput(format!(
            "LOCAL_ONLY_REJECTED: non-loopback endpoint '{trimmed}' (host '{host_clean}') is forbidden in local-only mode; only localhost, 127.0.0.0/8, and [::1] are permitted"
        )));
    }

    Ok(trimmed.trim_end_matches('/').to_string())
}

#[derive(Debug, Clone)]
pub struct PincherSourceConfig {
    pub repo: PathBuf,
    pub events_dir: Option<PathBuf>,
    pub pincher_url: Option<String>,
    pub auth_token: Option<String>,
    pub pincher_bin: Option<PathBuf>,
    pub expected_repo_id: Option<String>,
    pub strict_repo_scope: bool,
    pub stale_after_seconds: u64,
    pub http_timeout_ms: u64,
    pub http_connect_timeout_ms: u64,
    pub http_read_timeout_ms: u64,
    pub local_only: bool,
}

impl PincherSourceConfig {
    pub fn for_repo(repo: impl Into<PathBuf>) -> Self {
        Self {
            repo: repo.into(),
            events_dir: None,
            pincher_url: None,
            auth_token: std::env::var("PINCHER_AUTH_TOKEN").ok(),
            pincher_bin: None,
            expected_repo_id: None,
            strict_repo_scope: false,
            stale_after_seconds: DEFAULT_STALE_AFTER_SECONDS,
            http_timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
            http_connect_timeout_ms: DEFAULT_HTTP_CONNECT_TIMEOUT_MS,
            http_read_timeout_ms: DEFAULT_HTTP_READ_TIMEOUT_MS,
            local_only: false,
        }
    }

    pub fn with_events_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.events_dir = Some(dir.into());
        self
    }

    pub fn with_pincher_url(mut self, url: impl Into<String>) -> Self {
        self.pincher_url = Some(url.into());
        self
    }

    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }

    pub fn with_pincher_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.pincher_bin = Some(bin.into());
        self
    }

    pub fn with_expected_repo_id(mut self, repo_id: impl Into<String>) -> Self {
        self.expected_repo_id = Some(repo_id.into());
        self
    }

    pub fn with_strict_repo_scope(mut self, strict: bool) -> Self {
        self.strict_repo_scope = strict;
        self
    }

    pub fn with_stale_after_seconds(mut self, seconds: u64) -> Self {
        self.stale_after_seconds = seconds;
        self
    }

    pub fn with_http_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.http_timeout_ms = timeout_ms;
        self.http_connect_timeout_ms = timeout_ms;
        self.http_read_timeout_ms = timeout_ms;
        self
    }

    pub fn with_connect_timeout_ms(mut self, connect_ms: u64) -> Self {
        self.http_connect_timeout_ms = connect_ms;
        self
    }

    pub fn with_read_timeout_ms(mut self, read_ms: u64) -> Self {
        self.http_read_timeout_ms = read_ms;
        self
    }

    pub fn with_local_only(mut self, local_only: bool) -> Self {
        self.local_only = local_only;
        self
    }
}

#[derive(Debug, Clone, Default)]
struct FileCursor {
    byte_offset: u64,
    last_sequence: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct PincherPollResult {
    pub events: Vec<SourceEvent>,
    pub freshness: SourceFreshness,
    pub transport: String,
    pub diagnostics: Vec<String>,
}

/// Foreground, daemonless adapter for Pincher `pincher.host.v1` event streams.
///
/// Supports three transports:
/// 1. Live `pincher serve` HTTP endpoint (`--pincher-url` + `PINCHER_AUTH_TOKEN`)
/// 2. Pincher CLI subprocess (`--pincher-bin`, `pincher runs` & `pincher events`)
/// 3. Persisted `pincher.host.v1` JSONL files (`--events-dir` or `~/.cache/pincher/runs/<repo-hash>/*.jsonl`)
#[derive(Debug)]
pub struct PincherSourceAdapter {
    config: PincherSourceConfig,
    file_cursors: HashMap<PathBuf, FileCursor>,
    run_cursors: BTreeMap<String, u64>,
    seen_order: VecDeque<String>,
    seen_set: HashSet<String>,
    latest_event_unix: Option<i64>,
    total_events_seen: usize,
    last_error: Option<String>,
}

impl PincherSourceAdapter {
    pub fn new(config: PincherSourceConfig) -> Self {
        Self {
            config,
            file_cursors: HashMap::new(),
            run_cursors: BTreeMap::new(),
            seen_order: VecDeque::new(),
            seen_set: HashSet::new(),
            latest_event_unix: None,
            total_events_seen: 0,
            last_error: None,
        }
    }

    pub fn config(&self) -> &PincherSourceConfig {
        &self.config
    }

    pub fn repo_id(&self) -> String {
        self.config
            .expected_repo_id
            .clone()
            .unwrap_or_else(|| canonical_repo_id(&self.config.repo))
    }

    pub fn transport_label(&self) -> String {
        if let Some(url) = &self.config.pincher_url {
            format!("pincher/http ({url})")
        } else if let Some(bin) = &self.config.pincher_bin {
            format!("pincher/cli ({})", bin.display())
        } else if let Some(dir) = &self.config.events_dir {
            format!("pincher/jsonl ({})", dir.display())
        } else {
            "pincher/jsonl (cache)".to_string()
        }
    }

    pub fn poll(&mut self) -> PincherPollResult {
        self.poll_at(now_unix_seconds())
    }

    pub fn poll_at(&mut self, now_unix: u64) -> PincherPollResult {
        let mut diagnostics = Vec::new();
        let outcome = if self.config.pincher_url.is_some() {
            self.poll_http(&mut diagnostics)
        } else if self.config.pincher_bin.is_some() && self.config.events_dir.is_none() {
            self.poll_cli(&mut diagnostics)
        } else {
            self.poll_jsonl(&mut diagnostics)
        };

        match outcome {
            Ok(raw_events) => {
                let default_repo_id = self.repo_id();
                let mut events = Vec::with_capacity(raw_events.len());
                for mut event in raw_events {
                    if let Some(ref explicit_repo) = event.repo_id
                        && self.config.strict_repo_scope
                        && explicit_repo != &default_repo_id
                    {
                        diagnostics.push(format!(
                            "wrong-repo Pincher event {} rejected: expected {}, got {}",
                            event.event_id, default_repo_id, explicit_repo
                        ));
                        continue;
                    }
                    if event.repo_id.is_none() {
                        event.repo_id = Some(default_repo_id.clone());
                    }
                    events.push(event);
                }
                self.last_error = None;
                let freshness = self.compute_freshness(now_unix, !events.is_empty());
                PincherPollResult {
                    events,
                    freshness,
                    transport: self.transport_label(),
                    diagnostics,
                }
            }
            Err(reason) => {
                self.last_error = Some(reason.clone());
                diagnostics.push(reason.clone());
                PincherPollResult {
                    events: Vec::new(),
                    freshness: SourceFreshness::Unavailable { reason },
                    transport: self.transport_label(),
                    diagnostics,
                }
            }
        }
    }

    pub fn freshness_at(&self, now_unix: u64) -> SourceFreshness {
        self.compute_freshness(now_unix, false)
    }

    fn compute_freshness(&self, now_unix: u64, got_new_events: bool) -> SourceFreshness {
        if let Some(reason) = &self.last_error {
            return SourceFreshness::Unavailable {
                reason: reason.clone(),
            };
        }
        if let Some(latest) = self.latest_event_unix {
            let age = (now_unix as i64).saturating_sub(latest).max(0) as u64;
            if age > self.config.stale_after_seconds {
                return SourceFreshness::Stale { age_seconds: age };
            }
            return SourceFreshness::Fresh;
        }
        if got_new_events || self.total_events_seen > 0 {
            SourceFreshness::Fresh
        } else {
            SourceFreshness::Unknown
        }
    }

    fn remember_event(&mut self, event: &SourceEvent) -> bool {
        if !self.seen_set.insert(event.event_id.clone()) {
            return false;
        }
        self.seen_order.push_back(event.event_id.clone());
        while self.seen_order.len() > MAX_SEEN_EVENT_IDS {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen_set.remove(&oldest);
            }
        }
        self.total_events_seen += 1;
        if let Some(ts) = parse_iso8601_unix_seconds(&event.source_timestamp) {
            self.latest_event_unix = Some(self.latest_event_unix.map_or(ts, |prev| prev.max(ts)));
        }
        true
    }

    fn poll_jsonl(&mut self, diagnostics: &mut Vec<String>) -> Result<Vec<SourceEvent>, String> {
        let candidate_dirs = self.resolve_jsonl_dirs();
        let existing_dirs: Vec<PathBuf> = candidate_dirs
            .into_iter()
            .filter(|path| path.is_dir())
            .collect();

        if existing_dirs.is_empty() {
            return Err(match &self.config.events_dir {
                Some(dir) => format!("Pincher events directory not found: {}", dir.display()),
                None => "No Pincher event cache directory found for repository".to_string(),
            });
        }

        let mut jsonl_files = Vec::new();
        for dir in existing_dirs {
            collect_jsonl_files(&dir, 0, 2, &mut jsonl_files, diagnostics);
        }
        jsonl_files.sort();
        jsonl_files.dedup();

        let mut new_events = Vec::new();
        for path in jsonl_files {
            self.tail_jsonl_file(&path, &mut new_events, diagnostics);
        }
        Ok(new_events)
    }

    fn resolve_jsonl_dirs(&self) -> Vec<PathBuf> {
        if let Some(dir) = &self.config.events_dir {
            return vec![dir.clone()];
        }
        let state_dir = std::env::var_os("PINCHER_STATE_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache/pincher"))
            });
        let Some(base) = state_dir else {
            return Vec::new();
        };
        let runs_root = base.join("runs");
        let full_hash = repo_hash(&self.config.repo);
        let short_hash = &full_hash[..16];
        let mut dirs = vec![runs_root.join(short_hash), runs_root.join(&full_hash)];
        if !dirs.iter().any(|dir| dir.is_dir()) && runs_root.is_dir() {
            dirs.push(runs_root);
        }
        dirs
    }

    fn tail_jsonl_file(
        &mut self,
        path: &Path,
        out: &mut Vec<SourceEvent>,
        diagnostics: &mut Vec<String>,
    ) {
        let Ok(metadata) = fs::metadata(path) else {
            diagnostics.push(format!("cannot stat Pincher file {}", path.display()));
            return;
        };
        let file_len = metadata.len();
        let cursor = self.file_cursors.entry(path.to_path_buf()).or_default();
        if file_len < cursor.byte_offset {
            // File was truncated or rotated; replay from start.
            cursor.byte_offset = 0;
            cursor.last_sequence = None;
        }
        if file_len == cursor.byte_offset {
            return;
        }

        let Ok(mut file) = File::open(path) else {
            diagnostics.push(format!("cannot open Pincher file {}", path.display()));
            return;
        };
        if file.seek(SeekFrom::Start(cursor.byte_offset)).is_err() {
            diagnostics.push(format!("cannot seek Pincher file {}", path.display()));
            return;
        }

        let mut reader = BufReader::new(file);
        let mut offset = cursor.byte_offset;
        let mut last_seq = cursor.last_sequence;
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(bytes_read) => {
                    // Wait for complete newline-terminated lines if a writer is mid-flush.
                    let ends_with_newline = line.ends_with('\n');
                    let trimmed = line.trim();
                    if !ends_with_newline && serde_json::from_str::<Value>(trimmed).is_err() {
                        break;
                    }
                    offset += bytes_read as u64;
                    if trimmed.is_empty() {
                        continue;
                    }
                    match SourceEvent::from_json(trimmed) {
                        Ok(mut event) => {
                            if event.transport.is_none() {
                                event.transport = Some("jsonl".to_string());
                            }
                            if let (Some(seq), Some(prev)) = (event.sequence, last_seq)
                                && seq <= prev
                            {
                                continue;
                            }
                            if let Some(seq) = event.sequence {
                                last_seq = Some(last_seq.map_or(seq, |prev| prev.max(seq)));
                            }
                            if self.remember_event(&event) {
                                out.push(event);
                            }
                        }
                        Err(err) => {
                            diagnostics.push(format!(
                                "malformed JSONL event in {}: {err}",
                                path.display()
                            ));
                        }
                    }
                }
                Err(err) => {
                    diagnostics.push(format!("read error in {}: {err}", path.display()));
                    break;
                }
            }
        }

        if let Some(entry) = self.file_cursors.get_mut(path) {
            entry.byte_offset = offset;
            entry.last_sequence = last_seq;
        }
    }

    fn poll_cli(&mut self, diagnostics: &mut Vec<String>) -> Result<Vec<SourceEvent>, String> {
        let bin = self
            .config
            .pincher_bin
            .clone()
            .unwrap_or_else(|| PathBuf::from("pincher"));
        let runs_output = Command::new(&bin)
            .arg("runs")
            .arg("--repo")
            .arg(&self.config.repo)
            .arg("--json")
            .output()
            .map_err(|err| format!("failed to invoke {}: {err}", bin.display()))?;

        if !runs_output.status.success() {
            let stderr = String::from_utf8_lossy(&runs_output.stderr)
                .trim()
                .to_string();
            return Err(format!(
                "{} runs failed (exit {:?}): {}",
                bin.display(),
                runs_output.status.code(),
                if stderr.is_empty() {
                    "no stderr".to_string()
                } else {
                    stderr
                }
            ));
        }

        let runs_stdout = String::from_utf8_lossy(&runs_output.stdout);
        let run_ids = extract_run_ids(&runs_stdout);
        let mut collected = Vec::new();

        for run_id in run_ids {
            let mut cmd = Command::new(&bin);
            cmd.arg("events")
                .arg("--repo")
                .arg(&self.config.repo)
                .arg("--run-id")
                .arg(&run_id);
            let output = match cmd.output() {
                Ok(out) => out,
                Err(err) => {
                    diagnostics.push(format!("failed to read events for run {run_id}: {err}"));
                    continue;
                }
            };
            if !output.status.success() {
                diagnostics.push(format!(
                    "pincher events failed for run {run_id}: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
                continue;
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let parsed = parse_events_payload(&stdout, "cli", diagnostics);
            for event in parsed {
                let cursor = self.run_cursors.get(&run_id).copied().unwrap_or(0);
                if let Some(seq) = event.sequence {
                    if seq <= cursor {
                        continue;
                    }
                    self.run_cursors.insert(run_id.clone(), seq);
                }
                if self.remember_event(&event) {
                    collected.push(event);
                }
            }
        }

        Ok(collected)
    }

    fn poll_http(&mut self, diagnostics: &mut Vec<String>) -> Result<Vec<SourceEvent>, String> {
        let base_url = self
            .config
            .pincher_url
            .as_deref()
            .ok_or_else(|| "pincher_url not configured".to_string())?
            .trim_end_matches('/')
            .to_string();
        if self.config.local_only {
            validate_loopback_url(&base_url).map_err(|err| err.to_string())?;
        }
        let auth_token = self.config.auth_token.clone();

        let mut cfg = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_millis(
                self.config.http_connect_timeout_ms,
            )))
            .timeout_recv_response(Some(Duration::from_millis(
                self.config.http_read_timeout_ms,
            )))
            .timeout_recv_body(Some(Duration::from_millis(
                self.config.http_read_timeout_ms,
            )));
        if self.config.local_only {
            cfg = cfg.max_redirects(0);
        }
        let agent = cfg.build().new_agent();

        let encoded_repo = encode_query_component(&self.config.repo.to_string_lossy());
        let runs_url = format!("{base_url}/v1/runs?repo={encoded_repo}");
        let runs_body = http_get_text(&agent, &runs_url, auth_token.as_deref())?;
        let run_ids = extract_run_ids(&runs_body);

        let mut collected = Vec::new();
        if run_ids.is_empty() {
            // Try global events endpoint as fallback when runs list is empty or flattened.
            let events_url = format!("{base_url}/v1/events?repo={encoded_repo}");
            if let Ok(body) = http_get_events_or_sse(
                &agent,
                &events_url,
                auth_token.as_deref(),
                self.config.http_connect_timeout_ms,
                self.config.http_read_timeout_ms,
                self.config.local_only,
            ) {
                for event in parse_events_payload(&body, "http", diagnostics) {
                    if self.remember_event(&event) {
                        collected.push(event);
                    }
                }
            }
            return Ok(collected);
        }

        for run_id in run_ids {
            let after_seq = self.run_cursors.get(&run_id).copied().unwrap_or(0);
            let encoded_run = encode_query_component(&run_id);
            let legacy_events_url = format!(
                "{base_url}/v1/runs/{encoded_run}/events?repo={encoded_repo}&after_seq={after_seq}"
            );
            let sse_events_url = format!(
                "{base_url}/v1/events?repo={encoded_repo}&run_id={encoded_run}&after_seq={after_seq}"
            );
            let fetch =
                http_get_text(&agent, &legacy_events_url, auth_token.as_deref()).or_else(|_| {
                    http_get_events_or_sse(
                        &agent,
                        &sse_events_url,
                        auth_token.as_deref(),
                        self.config.http_connect_timeout_ms,
                        self.config.http_read_timeout_ms,
                        self.config.local_only,
                    )
                });
            match fetch {
                Ok(body) => {
                    for event in parse_events_payload(&body, "http", diagnostics) {
                        if let Some(seq) = event.sequence {
                            if seq <= after_seq {
                                continue;
                            }
                            let entry = self.run_cursors.entry(run_id.clone()).or_insert(0);
                            if seq > *entry {
                                *entry = seq;
                            }
                        }
                        if self.remember_event(&event) {
                            collected.push(event);
                        }
                    }
                }
                Err(err) => {
                    diagnostics.push(format!("failed fetching events for run {run_id}: {err}"));
                }
            }
        }

        Ok(collected)
    }
}

impl EventSourceAdapter for PincherSourceAdapter {
    fn name(&self) -> &str {
        if self.config.pincher_url.is_some() {
            "pincher/http"
        } else if self.config.pincher_bin.is_some() && self.config.events_dir.is_none() {
            "pincher/cli"
        } else {
            "pincher/jsonl"
        }
    }

    fn load(&self) -> Result<Vec<SourceEvent>, SourceError> {
        let mut fresh = Self::new(self.config.clone());
        let result = fresh.poll();
        match result.freshness {
            SourceFreshness::Unavailable { reason } if result.events.is_empty() => {
                Err(SourceError::Unavailable(reason))
            }
            _ => Ok(result.events),
        }
    }
}

fn http_get_text(
    agent: &ureq::Agent,
    url: &str,
    auth_token: Option<&str>,
) -> Result<String, String> {
    let mut req = agent.get(url);
    if let Some(token) = auth_token
        && !token.is_empty()
    {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }
    let mut response = req
        .call()
        .map_err(|err| format!("HTTP request to {url} failed: {err}"))?;
    response
        .body_mut()
        .read_to_string()
        .map_err(|err| format!("failed reading HTTP body from {url}: {err}"))
}

fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Fetches events from either a bounded JSON/JSONL endpoint or Pincher's live
/// SSE `/v1/events` replay stream without blocking until global timeout.
fn http_get_events_or_sse(
    agent: &ureq::Agent,
    url: &str,
    auth_token: Option<&str>,
    http_connect_timeout_ms: u64,
    http_read_timeout_ms: u64,
    local_only: bool,
) -> Result<String, String> {
    let sse_read_ms = http_read_timeout_ms.clamp(50, 250);
    let mut cfg = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_millis(http_connect_timeout_ms)))
        .timeout_recv_response(Some(Duration::from_millis(http_read_timeout_ms)))
        .timeout_recv_body(Some(Duration::from_millis(sse_read_ms)));
    if local_only {
        cfg = cfg.max_redirects(0);
    }
    let sse_agent = cfg.build().new_agent();
    let _ = agent;
    let mut req = sse_agent.get(url);
    if let Some(token) = auth_token
        && !token.is_empty()
    {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }
    let mut response = req
        .call()
        .map_err(|err| format!("HTTP request to {url} failed: {err}"))?;
    let is_sse = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
    if !is_sse {
        return response
            .body_mut()
            .read_to_string()
            .map_err(|err| format!("failed reading HTTP body from {url}: {err}"));
    }

    let mut reader = BufReader::new(response.body_mut().as_reader());
    let mut jsonl = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim();
                if let Some(data) = trimmed.strip_prefix("data:") {
                    let payload = data.trim();
                    if !payload.is_empty() {
                        jsonl.push_str(payload);
                        jsonl.push('\n');
                    }
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                // Bounded SSE replay window elapsed; return all replayed events cleanly.
                break;
            }
            Err(err) => {
                if !jsonl.is_empty() {
                    break;
                }
                return Err(format!("failed reading SSE body from {url}: {err}"));
            }
        }
    }
    Ok(jsonl)
}

fn extract_run_ids(raw: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let array = val
        .as_array()
        .or_else(|| val.get("runs").and_then(Value::as_array));
    let Some(items) = array else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            item.as_str()
                .map(str::to_owned)
                .or_else(|| {
                    item.get("run_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .or_else(|| item.get("id").and_then(Value::as_str).map(str::to_owned))
        })
        .collect()
}

fn parse_events_payload(
    raw: &str,
    default_transport: &str,
    diagnostics: &mut Vec<String>,
) -> Vec<SourceEvent> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // Try JSON array or `{ "events": [...] }` first.
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(items) = val
            .as_array()
            .or_else(|| val.get("events").and_then(Value::as_array))
        {
            let mut parsed = Vec::new();
            for item in items {
                match SourceEvent::from_json(&item.to_string()) {
                    Ok(mut event) => {
                        if event.transport.is_none() {
                            event.transport = Some(default_transport.to_string());
                        }
                        parsed.push(event);
                    }
                    Err(err) => diagnostics.push(format!("invalid Pincher event: {err}")),
                }
            }
            return parsed;
        }
        // Single JSON object event
        if val.is_object() {
            match SourceEvent::from_json(trimmed) {
                Ok(mut event) => {
                    if event.transport.is_none() {
                        event.transport = Some(default_transport.to_string());
                    }
                    return vec![event];
                }
                Err(err) => diagnostics.push(format!("invalid Pincher event object: {err}")),
            }
            return Vec::new();
        }
    }

    // Fallback: JSONL lines.
    let mut parsed = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        match SourceEvent::from_json(l) {
            Ok(mut event) => {
                if event.transport.is_none() {
                    event.transport = Some(default_transport.to_string());
                }
                parsed.push(event);
            }
            Err(err) => diagnostics.push(format!("invalid Pincher JSONL line: {err}")),
        }
    }
    parsed
}

fn collect_jsonl_files(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<PathBuf>,
    diagnostics: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        diagnostics.push(format!("cannot read directory {}", dir.display()));
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if depth < max_depth {
                collect_jsonl_files(&path, depth + 1, max_depth, out, diagnostics);
            }
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("jsonl") {
            out.push(path);
        }
    }
}

/// Deterministic canonical repository identifier (`repo:<short-sha256>`).
pub fn canonical_repo_id(repo: &Path) -> String {
    let full = repo_hash(repo);
    format!("repo:{}", &full[..16])
}

/// Deterministic SHA-256 hex digest of the canonical repository path.
pub fn repo_hash(repo: &Path) -> String {
    let canonical = fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    sha256_hex(canonical.to_string_lossy().as_bytes())
}

/// Pure safe Rust SHA-256 (FIPS 180-4) for deterministic repo path and receipt hashing.
pub fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64) * 8;
    let mut padded = input.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (idx, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[idx] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

/// Pass-through model entry returned verbatim by Pincher's `GET /v1/models`.
/// Amnion never fabricates model IDs or reasoning effort tiers locally.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelCatalogEntry {
    #[serde(alias = "model")]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(
        default,
        alias = "display_label",
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name: Option<String>,
    #[serde(
        default,
        alias = "supported_efforts",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub reasoning_efforts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_tools: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modalities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_streaming: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ModelCatalogEntry {
    /// Returns non-conversational modalities when this catalog entry advertises
    /// modalities without `text_generation` (for example `embedding`, `vision`,
    /// `asr`, or `tts`).
    pub fn incompatible_conversational_modalities(&self) -> Vec<String> {
        incompatible_conversational_modalities(&self.modalities)
    }

    /// Returns `Some(true)` when `text_generation` is advertised, `Some(false)`
    /// when only non-conversational modalities are advertised, and `None` when
    /// the backend omitted modality metadata.
    pub fn is_conversational_compatible(&self) -> Option<bool> {
        if self.modalities.is_empty() {
            None
        } else {
            Some(self.incompatible_conversational_modalities().is_empty())
        }
    }
}

/// Pass-through live model catalog returned by Pincher `GET /v1/models`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ModelCatalogResponse {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub active_model: Option<String>,
    #[serde(default)]
    pub active_reasoning_effort: Option<String>,
    #[serde(default)]
    pub config_revision: Option<String>,
    #[serde(default)]
    pub models: Vec<ModelCatalogEntry>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Request payload forwarded to Pincher `POST /v1/provider` with optional `reasoning_effort`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProviderUpdateRequest {
    #[serde(default, alias = "provider", skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_scope: Option<String>,
    #[serde(default)]
    pub persist: bool,
}

impl ProviderUpdateRequest {
    /// Fail-closed validation enforced whenever `--local-only` or
    /// `egress_scope = "local_only"` is requested.
    ///
    /// Rejects non-loopback `base_url`, non-local `egress_scope`, `:cloud` model
    /// tags, and hosted-only cloud provider names without a loopback `base_url`.
    pub fn validate_local_only(&self) -> Result<(), PincherClientError> {
        if let Some(ref scope) = self.egress_scope {
            let trimmed = scope.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("local_only") {
                return Err(PincherClientError::InvalidInput(format!(
                    "LOCAL_ONLY_REJECTED: egress_scope '{trimmed}' conflicts with local-only mode"
                )));
            }
        }
        let mut has_loopback_base_url = false;
        if let Some(ref url) = self.base_url
            && !url.trim().is_empty()
        {
            validate_loopback_url(url)?;
            has_loopback_base_url = true;
        }
        if let Some(ref model) = self.model {
            let lower = model.trim().to_ascii_lowercase();
            if lower.contains(":cloud") {
                return Err(PincherClientError::InvalidInput(format!(
                    "LOCAL_ONLY_REJECTED: cloud-tagged model '{model}' is forbidden in local-only mode"
                )));
            }
        }
        if let Some(ref provider) = self.provider_name {
            let lower = provider.trim().to_ascii_lowercase();
            if HOSTED_ONLY_PROVIDERS.contains(&lower.as_str()) && !has_loopback_base_url {
                return Err(PincherClientError::InvalidInput(format!(
                    "LOCAL_ONLY_REJECTED: hosted provider '{provider}' cannot be selected in local-only mode without an explicit loopback base_url"
                )));
            }
        }
        Ok(())
    }
}

/// Pass-through provider status snapshot returned by Pincher `GET /v1/provider` and `POST /v1/provider`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ProviderStatusSnapshot {
    #[serde(default)]
    pub configured: bool,
    #[serde(default, alias = "provider")]
    pub provider_name: String,
    #[serde(default)]
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_source: Option<String>,
    #[serde(default)]
    pub is_fixture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_tools: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modalities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_streaming: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Explicit bounded repository initialization request for Pincher `POST /v1/init-repo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitRepoRequest {
    pub path: String,
    pub create_git_if_missing: bool,
}

/// Pass-through response from Pincher `POST /v1/init-repo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct InitRepoResponse {
    #[serde(default)]
    pub initialized: bool,
    #[serde(default, alias = "requested_path")]
    pub path: String,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub git_created: bool,
    #[serde(default)]
    pub decapod_initialized: bool,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl InitRepoResponse {
    /// Returns Pincher's canonicalized path when reported, falling back to `path`.
    pub fn canonical_or_requested_path(&self) -> &str {
        self.extra
            .get("canonical_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.path.as_str())
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PincherClientError {
    #[error("Pincher HTTP endpoint is not configured")]
    NotConfigured,
    #[error("invalid request parameter: {0}")]
    InvalidInput(String),
    #[error("Pincher transport error ({disposition:?}): {message}")]
    Transport {
        disposition: Option<ProviderErrorDisposition>,
        message: String,
    },
    #[error("Pincher returned HTTP {status} ({disposition:?}): {message}")]
    HttpStatus {
        status: u16,
        disposition: Option<ProviderErrorDisposition>,
        message: String,
    },
    #[error("invalid Pincher response JSON: {0}")]
    Decode(String),
}

impl PincherClientError {
    pub fn disposition(&self) -> Option<ProviderErrorDisposition> {
        match self {
            Self::Transport { disposition, .. } | Self::HttpStatus { disposition, .. } => {
                *disposition
            }
            Self::NotConfigured | Self::InvalidInput(_) | Self::Decode(_) => None,
        }
    }
}

/// Thin pass-through HTTP client for Pincher's live model catalog, provider
/// updates, and explicit bounded repository initialization.
#[derive(Debug, Clone)]
pub struct PincherClient {
    base_url: String,
    auth_token: Option<String>,
    http_timeout_ms: u64,
    http_connect_timeout_ms: u64,
    http_read_timeout_ms: u64,
    local_only: bool,
}

impl PincherClient {
    pub fn new(base_url: impl Into<String>, auth_token: Option<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            auth_token: auth_token.or_else(|| std::env::var("PINCHER_AUTH_TOKEN").ok()),
            http_timeout_ms: DEFAULT_HTTP_READ_TIMEOUT_MS,
            http_connect_timeout_ms: DEFAULT_HTTP_CONNECT_TIMEOUT_MS,
            http_read_timeout_ms: DEFAULT_HTTP_READ_TIMEOUT_MS,
            local_only: false,
        }
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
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

    pub fn timeout_ms(&self) -> u64 {
        self.http_timeout_ms
    }

    pub fn connect_timeout_ms(&self) -> u64 {
        self.http_connect_timeout_ms
    }

    pub fn read_timeout_ms(&self) -> u64 {
        self.http_read_timeout_ms
    }

    pub fn is_local_only(&self) -> bool {
        self.local_only
    }

    fn ensure_base_url(&self) -> Result<&str, PincherClientError> {
        let trimmed = self.base_url.trim();
        if trimmed.is_empty() {
            return Err(PincherClientError::NotConfigured);
        }
        if self.local_only {
            validate_loopback_url(trimmed)?;
        }
        Ok(trimmed)
    }

    fn build_agent(&self) -> ureq::Agent {
        let mut cfg = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_millis(self.http_connect_timeout_ms)))
            .timeout_recv_response(Some(Duration::from_millis(self.http_read_timeout_ms)))
            .timeout_recv_body(Some(Duration::from_millis(self.http_read_timeout_ms)))
            .http_status_as_error(false);
        if self.local_only {
            cfg = cfg.max_redirects(0);
        }
        cfg.build().new_agent()
    }

    fn get_text(&self, url: &str) -> Result<String, PincherClientError> {
        let agent = self.build_agent();
        let mut req = agent.get(url);
        if let Some(token) = self.auth_token.as_deref()
            && !token.is_empty()
        {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }
        let mut response = req.call().map_err(classify_transport_error)?;
        let status = response.status().as_u16();
        let text =
            response
                .body_mut()
                .read_to_string()
                .map_err(|err| PincherClientError::Transport {
                    disposition: Some(ProviderErrorDisposition::StreamIncomplete),
                    message: err.to_string(),
                })?;
        if self.local_only && (300..400).contains(&status) {
            return Err(PincherClientError::InvalidInput(format!(
                "LOCAL_ONLY_REJECTED: HTTP redirect ({status}) blocked in local-only mode"
            )));
        }
        if !(200..300).contains(&status) {
            return Err(classify_http_error(status, &text));
        }
        Ok(text)
    }

    /// Pass-through query for Pincher's live model catalog (`GET /v1/models`).
    pub fn fetch_models(&self) -> Result<ModelCatalogResponse, PincherClientError> {
        let base_url = self.ensure_base_url()?;
        let url = format!("{base_url}/v1/models");
        let text = self.get_text(&url)?;

        let value: Value = serde_json::from_str(&text)
            .map_err(|err| PincherClientError::Decode(err.to_string()))?;
        if value.is_array() {
            let models: Vec<ModelCatalogEntry> = serde_json::from_value(value)
                .map_err(|err| PincherClientError::Decode(err.to_string()))?;
            return Ok(ModelCatalogResponse {
                models,
                ..ModelCatalogResponse::default()
            });
        }
        serde_json::from_value(value).map_err(|err| PincherClientError::Decode(err.to_string()))
    }

    /// Pass-through query for Pincher's active provider status (`GET /v1/provider`).
    pub fn fetch_provider_status(&self) -> Result<ProviderStatusSnapshot, PincherClientError> {
        let base_url = self.ensure_base_url()?;
        let url = format!("{base_url}/v1/provider");
        let text = self.get_text(&url)?;
        serde_json::from_str(&text).map_err(|err| PincherClientError::Decode(err.to_string()))
    }

    /// Pass-through update for provider/model/reasoning_effort (`POST /v1/provider`).
    pub fn update_provider(
        &self,
        update: &ProviderUpdateRequest,
    ) -> Result<ProviderStatusSnapshot, PincherClientError> {
        let base_url = self.ensure_base_url()?;
        let enforces_local_only = self.local_only
            || update
                .egress_scope
                .as_deref()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("local_only"));
        if enforces_local_only {
            update.validate_local_only()?;
        }
        let url = format!("{base_url}/v1/provider");
        let text = self.post_json(&url, &serde_json::to_value(update).unwrap_or(Value::Null))?;
        serde_json::from_str(&text).map_err(|err| PincherClientError::Decode(err.to_string()))
    }

    /// Explicit bounded repository initialization (`POST /v1/init-repo`).
    pub fn init_repo(
        &self,
        path: &Path,
        create_git_if_missing: bool,
    ) -> Result<InitRepoResponse, PincherClientError> {
        let base_url = self.ensure_base_url()?;
        let raw_path = path.to_string_lossy().trim().to_string();
        if raw_path.is_empty() || raw_path.contains('\0') {
            return Err(PincherClientError::InvalidInput(
                "repository path must be non-empty and valid".to_string(),
            ));
        }
        if contains_sensitive_material(&raw_path) {
            return Err(PincherClientError::InvalidInput(
                "repository path contains sensitive material".to_string(),
            ));
        }
        let url = format!("{base_url}/v1/init-repo");
        let body = json!({
            "path": raw_path,
            "create_git_if_missing": create_git_if_missing,
        });
        let text = self.post_json(&url, &body)?;
        let mut resp: InitRepoResponse = serde_json::from_str(&text)
            .map_err(|err| PincherClientError::Decode(err.to_string()))?;
        if let Some(canonical) = resp
            .extra
            .get("canonical_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            resp.path = canonical.to_string();
        }
        Ok(resp)
    }

    /// Submit a typed `darkmatter.orchestration_envelope.v1` payload to Pincher
    /// `POST /v1/intents` without scraping or rewriting `user_prompt`, returning
    /// a concise `ack -> (question) -> result` [`LifecycleCard`] (#38).
    pub fn submit_orchestration_envelope(
        &self,
        repo: &Path,
        envelope: &OrchestrationEnvelope,
    ) -> Result<LifecycleCard, PincherClientError> {
        self.submit_orchestration_envelope_optional_repo(Some(repo), envelope)
    }

    /// Submit a typed `darkmatter.orchestration_envelope.v1` payload with optional
    /// repository selection (#40).
    ///
    /// When `repo` is `None` (e.g. Darkmatter `All Workspaces` unselected focus),
    /// sends `"repo": null` and `"scope": "estate_unselected"` without inventing
    /// or defaulting to an arbitrary repository. Routes `ReadOnlyInquiry` to
    /// `POST /v1/explain` and `Clarification` / `GovernedExecution` to `POST /v1/intents`.
    pub fn submit_orchestration_envelope_optional_repo(
        &self,
        repo: Option<&Path>,
        envelope: &OrchestrationEnvelope,
    ) -> Result<LifecycleCard, PincherClientError> {
        let base_url = self.ensure_base_url()?;
        envelope
            .validate()
            .map_err(|err| PincherClientError::InvalidInput(err.to_string()))?;
        let repo_value = match repo {
            Some(path) => {
                let raw_repo = path.to_string_lossy().trim().to_string();
                if raw_repo.is_empty() || raw_repo.contains('\0') {
                    return Err(PincherClientError::InvalidInput(
                        "repository path must be non-empty and valid".to_string(),
                    ));
                }
                Value::String(raw_repo)
            }
            None => Value::Null,
        };
        let endpoint = match envelope.interaction_mode {
            crate::orchestration::InteractionMode::ReadOnlyInquiry => "/v1/explain",
            crate::orchestration::InteractionMode::Clarification
            | crate::orchestration::InteractionMode::GovernedExecution => "/v1/intents",
        };
        let url = format!("{base_url}{endpoint}");
        let body = json!({
            "repo": repo_value,
            "scope": if repo.is_none() { "estate_unselected" } else { "repository" },
            "interaction_mode": envelope.interaction_mode.as_str(),
            "prompt": envelope.user_prompt,
            "orchestration_envelope": envelope,
        });
        let text = self.post_json(&url, &body)?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|err| PincherClientError::Decode(err.to_string()))?;
        parse_lifecycle_card_response(&value, envelope)
    }

    fn post_json(&self, url: &str, body: &Value) -> Result<String, PincherClientError> {
        let agent = self.build_agent();
        let mut req = agent.post(url);
        if let Some(token) = self.auth_token.as_deref()
            && !token.is_empty()
        {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }
        let mut response = req.send_json(body).map_err(classify_transport_error)?;
        let status = response.status().as_u16();
        let text =
            response
                .body_mut()
                .read_to_string()
                .map_err(|err| PincherClientError::Transport {
                    disposition: Some(ProviderErrorDisposition::StreamIncomplete),
                    message: err.to_string(),
                })?;
        if self.local_only && (300..400).contains(&status) {
            return Err(PincherClientError::InvalidInput(format!(
                "LOCAL_ONLY_REJECTED: HTTP redirect ({status}) blocked in local-only mode"
            )));
        }
        if !(200..300).contains(&status) {
            return Err(classify_http_error(status, &text));
        }
        Ok(text)
    }
}

fn classify_transport_error(err: ureq::Error) -> PincherClientError {
    let msg = err.to_string();
    let lower = msg.to_lowercase();
    let disposition = if lower.contains("timeout") || lower.contains("timed out") {
        Some(ProviderErrorDisposition::Timeout)
    } else if lower.contains("cancel") {
        Some(ProviderErrorDisposition::Cancelled)
    } else if lower.contains("eof") || lower.contains("incomplete") {
        Some(ProviderErrorDisposition::StreamIncomplete)
    } else {
        None
    };
    PincherClientError::Transport {
        disposition,
        message: msg,
    }
}

fn classify_http_error(status: u16, body: &str) -> PincherClientError {
    let parsed = serde_json::from_str::<Value>(body).ok();
    let explicit_disposition = parsed
        .as_ref()
        .and_then(|v| {
            v.get("disposition")
                .or_else(|| v.get("error_kind"))
                .or_else(|| v.get("kind"))
                .or_else(|| v.get("code"))
                .or_else(|| v.pointer("/error/disposition"))
                .or_else(|| v.pointer("/error/kind"))
                .or_else(|| v.pointer("/error/code"))
                .and_then(Value::as_str)
        })
        .and_then(ProviderErrorDisposition::parse);
    let disposition = explicit_disposition.or(match status {
        401 | 403 => Some(ProviderErrorDisposition::AuthRequired),
        408 | 504 => Some(ProviderErrorDisposition::Timeout),
        413 => Some(ProviderErrorDisposition::ContextLengthExceeded),
        429 => Some(ProviderErrorDisposition::RateLimited),
        _ => None,
    });
    let error_code = parsed.as_ref().and_then(|v| {
        v.get("code")
            .or_else(|| v.pointer("/error/code"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });
    let raw_message = parsed
        .as_ref()
        .and_then(|v| {
            v.get("message")
                .or_else(|| v.get("error").and_then(|e| e.get("message").or(Some(e))))
                .and_then(Value::as_str)
        })
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if body.trim().is_empty() {
                format!("HTTP {status}")
            } else {
                body.trim().to_string()
            }
        });
    let message = match error_code {
        Some(code) if !raw_message.contains(code) => format!("{code}: {raw_message}"),
        _ => raw_message,
    };
    PincherClientError::HttpStatus {
        status,
        disposition,
        message,
    }
}

fn parse_lifecycle_card_response(
    value: &Value,
    envelope: &OrchestrationEnvelope,
) -> Result<LifecycleCard, PincherClientError> {
    let source_obj = value.get("lifecycle").unwrap_or(value);
    let run_id = source_obj
        .get("run_id")
        .and_then(Value::as_str)
        .or_else(|| value.pointer("/summary/run_id").and_then(Value::as_str))
        .or_else(|| {
            value
                .pointer("/run_detail/summary/run_id")
                .and_then(Value::as_str)
        })
        .map(str::to_owned);
    let state = match source_obj.get("state").and_then(Value::as_str) {
        Some("ack") => ConciseLifecycleState::Ack,
        Some("question") => ConciseLifecycleState::Question,
        Some("result") => ConciseLifecycleState::Result,
        Some(other) => {
            return Err(PincherClientError::Decode(format!(
                "unsupported concise lifecycle state `{other}`"
            )));
        }
        None => ConciseLifecycleState::Ack,
    };
    let summary = source_obj
        .get("summary")
        .and_then(Value::as_str)
        .or_else(|| value.get("lifecycle_summary").and_then(Value::as_str))
        .map(redact_secrets)
        .unwrap_or_else(|| "Accepted by primary orchestrator".to_string());
    let question = source_obj
        .get("question")
        .and_then(Value::as_str)
        .map(|s| redact_secrets(s.trim()))
        .filter(|s| !s.is_empty());
    let effective_route: Option<HarnessRoute> = source_obj
        .get("effective_route")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .or_else(|| envelope.effective_route.clone());
    let usage_posture: Option<UsageBudgetPosture> = source_obj
        .get("usage_posture")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .or_else(|| envelope.usage_posture.clone());
    let todo_id = value
        .pointer("/run_detail/summary/todo_id")
        .or_else(|| value.pointer("/summary/todo_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let worktree_path = value
        .pointer("/run_detail/summary/worktree_path")
        .or_else(|| value.pointer("/summary/worktree_path"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let id = value
        .pointer("/run_detail/summary/intent_id")
        .or_else(|| value.pointer("/summary/intent_id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| run_id.clone())
        .unwrap_or_else(|| format!("card_{}", now_unix_seconds()));
    let now = now_iso8601();

    Ok(LifecycleCard {
        schema_version: LIFECYCLE_CARD_SCHEMA_V1.to_string(),
        id,
        run_id,
        repo_id: envelope.repo_id.clone(),
        prompt: redact_secrets(&envelope.user_prompt),
        state,
        summary,
        question: if state == ConciseLifecycleState::Question {
            question
        } else {
            None
        },
        effective_route,
        route_source: Some(envelope.route_source),
        todo_id,
        worktree_path,
        usage_posture,
        created_at: now.clone(),
        updated_at: now,
    })
}

/// Helper to create a `source.unavailable` event when an adapter cannot reach Pincher.
pub fn unavailable_event(intent_id: &str, reason: &str, timestamp: &str) -> SourceEvent {
    SourceEvent::new(
        format!("pincher-unavailable-{intent_id}"),
        "source.unavailable",
        timestamp,
        SourceType::Pincher,
        intent_id,
    )
    .with_freshness(SourceFreshness::Unavailable {
        reason: reason.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn jsonl_incremental_tailing_respects_sequence_cursor_and_deduplicates() {
        let dir = tempdir().expect("tempdir");
        let file_path = dir.path().join("run-1.jsonl");
        let mut f = File::create(&file_path).expect("create jsonl");
        writeln!(
            f,
            r#"{{"schema_version":"pincher.host.v1","event_id":"e1","event_type":"intent.created","source_timestamp":"2026-12-05T10:00:00Z","source_type":"pincher","sequence":1,"intent_id":"i1","payload":{{"title":"Live task"}}}}"#
        )
        .expect("write line 1");
        writeln!(
            f,
            r#"{{"schema_version":"pincher.host.v1","event_id":"e2","event_type":"run.started","source_timestamp":"2026-12-05T10:00:01Z","source_type":"pincher","sequence":2,"intent_id":"i1","run_id":"run-1","payload":{{}}}}"#
        )
        .expect("write line 2");
        // Duplicate event_id should be ignored
        writeln!(
            f,
            r#"{{"schema_version":"pincher.host.v1","event_id":"e2","event_type":"run.started","source_timestamp":"2026-12-05T10:00:01Z","source_type":"pincher","sequence":2,"intent_id":"i1","run_id":"run-1","payload":{{}}}}"#
        )
        .expect("write dup");
        f.flush().expect("flush");

        let config = PincherSourceConfig::for_repo(dir.path()).with_events_dir(dir.path());
        let mut adapter = PincherSourceAdapter::new(config);
        let ts_fresh = parse_iso8601_unix_seconds("2026-12-05T10:00:10Z").unwrap() as u64;

        let first = adapter.poll_at(ts_fresh);
        assert_eq!(first.events.len(), 2);
        assert_eq!(first.freshness, SourceFreshness::Fresh);

        // Second poll with no new lines returns empty and stays Fresh.
        let second = adapter.poll_at(ts_fresh + 5);
        assert!(second.events.is_empty());
        assert_eq!(second.freshness, SourceFreshness::Fresh);

        // Append a third event and verify incremental tailing picks up only the new event.
        writeln!(
            f,
            r#"{{"schema_version":"pincher.host.v1","event_id":"e3","event_type":"assistant.message","source_timestamp":"2026-12-05T10:00:20Z","source_type":"pincher","sequence":3,"intent_id":"i1","payload":{{"content":"Done inspecting"}}}}"#
        )
        .expect("write line 3");
        f.flush().expect("flush");

        let third = adapter.poll_at(ts_fresh + 20);
        assert_eq!(third.events.len(), 1);
        assert_eq!(third.events[0].event_id, "e3");

        // Poll far in the future marks source Stale.
        let stale = adapter.poll_at(ts_fresh + 1_000);
        assert!(matches!(stale.freshness, SourceFreshness::Stale { .. }));
    }

    #[test]
    fn missing_events_dir_reports_unavailable() {
        let dir = tempdir().expect("tempdir");
        let missing = dir.path().join("does-not-exist");
        let config = PincherSourceConfig::for_repo(dir.path()).with_events_dir(missing);
        let mut adapter = PincherSourceAdapter::new(config);
        let result = adapter.poll();
        assert!(matches!(
            result.freshness,
            SourceFreshness::Unavailable { .. }
        ));
    }

    #[test]
    fn sha256_matches_standard_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn strict_repo_scope_rejects_wrong_repo_events_fail_closed() {
        let dir = tempdir().expect("tempdir");
        let file_path = dir.path().join("run-scope.jsonl");
        let mut f = File::create(&file_path).expect("create jsonl");
        writeln!(
            f,
            r#"{{"schema_version":"pincher.host.v1","event_id":"ok-1","event_type":"intent.created","source_timestamp":"2026-12-11T10:00:00Z","source_type":"pincher","sequence":1,"repo_id":"repo:expected","intent_id":"i1","payload":{{"title":"Expected repo"}}}}"#
        )
        .expect("write matching repo");
        writeln!(
            f,
            r#"{{"schema_version":"pincher.host.v1","event_id":"bad-1","event_type":"validation.receipt","source_timestamp":"2026-12-11T10:00:01Z","source_type":"decapod","sequence":2,"repo_id":"repo:foreign","intent_id":"i1","payload":{{"receipt_id":"rcpt-foreign","verified":true,"publication_ready":true}}}}"#
        )
        .expect("write foreign repo");
        f.flush().expect("flush");

        let config = PincherSourceConfig::for_repo(dir.path())
            .with_events_dir(dir.path())
            .with_expected_repo_id("repo:expected")
            .with_strict_repo_scope(true);
        let mut adapter = PincherSourceAdapter::new(config);
        let ts = parse_iso8601_unix_seconds("2026-12-11T10:00:05Z").unwrap() as u64;
        let res = adapter.poll_at(ts);
        assert_eq!(res.events.len(), 1);
        assert_eq!(res.events[0].event_id, "ok-1");
        assert!(
            res.diagnostics
                .iter()
                .any(|d| d.contains("wrong-repo Pincher event bad-1 rejected"))
        );
    }

    #[test]
    fn classify_http_error_preserves_typed_error_codes_and_dispositions() {
        let auth_err = classify_http_error(
            403,
            r#"{"code":"OPERATION_DENIED","error":"kernel rejected operation","status":403}"#,
        );
        match auth_err {
            PincherClientError::HttpStatus {
                status,
                disposition,
                message,
            } => {
                assert_eq!(status, 403);
                assert_eq!(disposition, Some(ProviderErrorDisposition::AuthRequired));
                assert!(message.contains("OPERATION_DENIED"));
                assert!(message.contains("kernel rejected operation"));
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn model_catalog_and_init_repo_deserialize_pincher_v060_wire_aliases() {
        let catalog_json = r#"{
            "schema_version": "pincher.model_catalog.v1",
            "provider": "nvidia",
            "models": [{
                "id": "mistralai/mistral-large-4-1t-a52b",
                "display_label": "Mistral Large 4",
                "provider": "nvidia",
                "supported_efforts": ["low", "medium", "high"],
                "supports_tools": true,
                "context_window": 131072
            }]
        }"#;
        let catalog: ModelCatalogResponse =
            serde_json::from_str(catalog_json).expect("deserialize pincher catalog");
        assert_eq!(catalog.models.len(), 1);
        assert_eq!(
            catalog.models[0].display_name.as_deref(),
            Some("Mistral Large 4")
        );
        assert_eq!(
            catalog.models[0].reasoning_efforts,
            vec!["low", "medium", "high"]
        );

        let init_json = r#"{
            "schema_version": "pincher.init_repo.v1",
            "requested_path": "/tmp/demo",
            "canonical_path": "/private/tmp/demo",
            "initialized": true,
            "message": "initialized"
        }"#;
        let init: InitRepoResponse =
            serde_json::from_str(init_json).expect("deserialize pincher init receipt");
        assert!(init.initialized);
        assert_eq!(init.path, "/tmp/demo");
        assert_eq!(init.canonical_or_requested_path(), "/private/tmp/demo");

        let refused_json = r#"{
            "schema_version": "pincher.init_repo.v1",
            "requested_path": "/tmp/missing",
            "canonical_path": null,
            "initialized": false,
            "message": "refused"
        }"#;
        let refused: InitRepoResponse =
            serde_json::from_str(refused_json).expect("deserialize refused pincher init receipt");
        assert!(!refused.initialized);
        assert_eq!(refused.canonical_or_requested_path(), "/tmp/missing");
    }

    #[test]
    fn poll_http_sends_repo_query_and_falls_back_to_pincher_sse_events_endpoint() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_paths);

        let handle = thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                seen_clone.lock().unwrap().push(path.clone());

                if path.starts_with("/v1/runs?") {
                    let body =
                        r#"{"schema_version":"pincher.host.v1","runs":[{"run_id":"run-sse-1"}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if path.starts_with("/v1/runs/run-sse-1/events") {
                    let body = r#"{"error":"not found"}"#;
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if path.starts_with("/v1/events?") {
                    let ev = r#"{"schema_version":"pincher.host.v1","event_id":"evt-sse-1","sequence":1,"event_type":"intent.created","source_timestamp":"2026-12-24T23:55:00Z","source_type":"pincher","freshness":"fresh","intent_id":"int-sse-1","run_id":"run-sse-1","inference_binding":{"provider":"nvidia","model":"qwen/qwen4-35b-a3b"},"payload":{"title":"Live SSE"}}"#;
                    let body = format!("id: evt-sse-1\nevent: intent.created\ndata: {ev}\n\n");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let dir = tempdir().expect("tempdir");
        let cfg = PincherSourceConfig::for_repo(dir.path())
            .with_pincher_url(format!("http://{addr}"))
            .with_auth_token("tok");
        let mut adapter = PincherSourceAdapter::new(cfg);
        let ts = parse_iso8601_unix_seconds("2026-12-24T23:55:05Z").unwrap() as u64;
        let poll = adapter.poll_at(ts);
        handle.join().expect("server thread");

        assert_eq!(poll.events.len(), 1);
        assert_eq!(poll.events[0].event_id, "evt-sse-1");
        assert_eq!(
            poll.events[0]
                .inference_binding
                .as_ref()
                .and_then(|b| b.model.as_deref()),
            Some("qwen/qwen4-35b-a3b")
        );
        let paths = seen_paths.lock().unwrap();
        assert!(paths[0].starts_with("/v1/runs?repo="));
        assert!(paths.iter().any(|p| p.starts_with("/v1/events?repo=")));
    }
}
