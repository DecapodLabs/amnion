use crate::events::{
    SourceEvent, SourceFreshness, SourceType, now_unix_seconds, parse_iso8601_unix_seconds,
};
use crate::sources::{EventSourceAdapter, SourceError};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const MAX_SEEN_EVENT_IDS: usize = 16_384;
const DEFAULT_STALE_AFTER_SECONDS: u64 = 300;
const DEFAULT_HTTP_TIMEOUT_MS: u64 = 2_000;

#[derive(Debug, Clone)]
pub struct PincherSourceConfig {
    pub repo: PathBuf,
    pub events_dir: Option<PathBuf>,
    pub pincher_url: Option<String>,
    pub auth_token: Option<String>,
    pub pincher_bin: Option<PathBuf>,
    pub stale_after_seconds: u64,
    pub http_timeout_ms: u64,
}

impl PincherSourceConfig {
    pub fn for_repo(repo: impl Into<PathBuf>) -> Self {
        Self {
            repo: repo.into(),
            events_dir: None,
            pincher_url: None,
            auth_token: std::env::var("PINCHER_AUTH_TOKEN").ok(),
            pincher_bin: None,
            stale_after_seconds: DEFAULT_STALE_AFTER_SECONDS,
            http_timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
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

    pub fn with_stale_after_seconds(mut self, seconds: u64) -> Self {
        self.stale_after_seconds = seconds;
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
        canonical_repo_id(&self.config.repo)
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
            Ok(mut events) => {
                let default_repo_id = self.repo_id();
                for event in &mut events {
                    if event.repo_id.is_none() {
                        event.repo_id = Some(default_repo_id.clone());
                    }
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
        let auth_token = self.config.auth_token.clone();

        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_millis(self.config.http_timeout_ms)))
            .build()
            .new_agent();

        let runs_url = format!("{base_url}/v1/runs");
        let runs_body = http_get_text(&agent, &runs_url, auth_token.as_deref())?;
        let run_ids = extract_run_ids(&runs_body);

        let mut collected = Vec::new();
        if run_ids.is_empty() {
            // Try global events endpoint as fallback when runs list is empty or flattened.
            let events_url = format!("{base_url}/v1/events");
            if let Ok(body) = http_get_text(&agent, &events_url, auth_token.as_deref()) {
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
            let events_url = format!("{base_url}/v1/runs/{run_id}/events?after_seq={after_seq}");
            match http_get_text(&agent, &events_url, auth_token.as_deref()) {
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
}
