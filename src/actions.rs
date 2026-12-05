use crate::events::now_iso8601;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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
}

#[derive(Debug, Clone)]
pub struct PincherActionRouter {
    pub pincher_bin: Option<PathBuf>,
    pub pincher_url: Option<String>,
    pub auth_token: Option<String>,
    pub http_timeout_ms: u64,
}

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
