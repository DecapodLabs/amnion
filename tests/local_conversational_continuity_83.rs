use amnion::actions::{ActionRouter, PincherActionExecutor, ReceiptState};
use amnion::app::{App, DetailTab};
use amnion::decapod_enrichment::verify_authorized_memoria_context_for_repo;
use amnion::events::{
    CONVERSATIONAL_MODALITY, NON_CONVERSATIONAL_MODALITIES, PINCHER_HOST_SCHEMA_V1,
    ProviderErrorDisposition, RunModelBinding, SourceEvent, SourceType,
    incompatible_conversational_modalities,
};
use amnion::fleet::{
    AuthorizedMemoriaContextRef, COLD_HANDOFF_CONTINUITY_SCHEMA_V1, ColdHandoffContinuityEnvelope,
    FleetError, HANDOFF_ENVELOPE_SCHEMA_V2, HandoffEnvelopeV2, MemoriaContextRejection,
    MemoriaContextVerificationPolicy, PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2, PincherHandoffEnvelopeV2,
    PincherRejectedHypothesisRecord, VerifiedUserCorrection,
    extract_verified_user_corrections_from_projection,
    extract_verified_user_corrections_from_thread, verify_authorized_memoria_ref,
};
use amnion::orchestration::{
    CanonicalHarness, HarnessRoute, OrchestrationEnvelope, PromptSource, RouteSource,
    canonical_available_harnesses_from_models, canonical_available_harnesses_with_probe,
};
use amnion::pincher_adapter::{
    ModelCatalogEntry, ModelCatalogResponse, PincherClient, PincherClientError,
    PincherSourceAdapter, PincherSourceConfig, ProviderUpdateRequest, is_loopback_url,
    validate_loopback_url,
};
use amnion::projection::{ConversationRole, IntentStatus, ProjectionEngine, Reducer};
use amnion::thread_interaction::{CoalescingPolicy, ThreadInputEvent, ThreadReconciler};
use amnion::ui;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;
use tempfile::tempdir;

fn sha256_hex_for_test(input: &[u8]) -> String {
    // Delegate via a canonical PincherHandoffEnvelopeV2 or known digest helper using
    // Amnion's public digest-verified surface? Even simpler: compute SHA-256 directly
    // via a minimal pure-Rust FIPS 180-4 helper in tests to independently cross-check!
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
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut data = input.to_vec();
    data.push(0x80);
    while (data.len() % 64) != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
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
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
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

fn render_app_to_text(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal.draw(|frame| ui::draw(frame, app)).expect("draw");
    let buf = terminal.backend().buffer().clone();
    if app.monochrome {
        for cell in buf.content() {
            assert_eq!(cell.fg, Color::Reset, "monochrome fg must be Reset");
            assert_eq!(cell.bg, Color::Reset, "monochrome bg must be Reset");
        }
    }
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn spawn_mock_pincher_server(
    expected_requests: usize,
    explain_delay_ms: u64,
) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock pincher");
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);

    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().expect("accept loopback client");
            count_clone.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body_bytes = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body_bytes).unwrap();
            }
            let req_parts: Vec<&str> = request_line.split_whitespace().collect();
            let method = req_parts.first().copied().unwrap_or("");
            let path = req_parts.get(1).copied().unwrap_or("");

            let (status_line, extra_headers, resp_body) = match (method, path) {
                ("GET", "/v1/models") => (
                    "HTTP/1.1 200 OK",
                    "",
                    json!({
                        "provider": "ollama",
                        "active_model": "local-coder-7b:q4_k_m",
                        "config_revision": "cfg-local-01",
                        "source": "ollama_loopback",
                        "models": [
                            {
                                "id": "local-coder-7b:q4_k_m",
                                "provider": "ollama",
                                "display_label": "Local Coder 7B (Q4_K_M)",
                                "model_version": "2026.08",
                                "model_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                                "endpoint_host": "127.0.0.1:11434",
                                "context_window": 32768,
                                "max_output_tokens": 8192,
                                "supports_tools": true,
                                "supports_streaming": true,
                                "quantization": "Q4_K_M",
                                "parameter_size": "7B",
                                "family": "open_coder",
                                "modalities": ["text_generation", "tools"],
                                "backend_kind": "ollama",
                                "backend_version": "0.6.4",
                                "egress_scope": "local_only",
                                "available": true
                            },
                            {
                                "id": "local-embed-small:latest",
                                "provider": "ollama",
                                "display_label": "Local Embedding Small",
                                "model_version": "1.2",
                                "model_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                                "endpoint_host": "127.0.0.1:11434",
                                "context_window": 8192,
                                "supports_tools": false,
                                "supports_streaming": false,
                                "quantization": "F16",
                                "parameter_size": "0.3B",
                                "family": "open_embed",
                                "modalities": ["embedding"],
                                "backend_kind": "ollama",
                                "backend_version": "0.6.4",
                                "egress_scope": "local_only",
                                "available": true
                            }
                        ]
                    })
                    .to_string(),
                ),
                ("GET", "/v1/provider") => (
                    "HTTP/1.1 200 OK",
                    "",
                    json!({
                        "configured": true,
                        "provider_name": "ollama",
                        "model": "local-coder-7b:q4_k_m",
                        "model_version": "2026.08",
                        "model_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                        "endpoint_host": "127.0.0.1:11434",
                        "egress_scope": "local_only",
                        "config_revision": "cfg-local-01",
                        "context_window": 32768,
                        "supports_tools": true,
                        "backend_kind": "ollama",
                        "backend_version": "0.6.4",
                        "modalities": ["text_generation", "tools"],
                        "key_source": "none_local",
                        "is_fixture": false
                    })
                    .to_string(),
                ),
                ("POST", "/v1/provider") => {
                    let req_val: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
                    let model = req_val["model"]
                        .as_str()
                        .unwrap_or("local-reasoner-14b:q5_k_m");
                    let provider = req_val["provider_name"].as_str().unwrap_or("llama_cpp");
                    let egress = req_val["egress_scope"].as_str().unwrap_or("local_only");
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        json!({
                            "configured": true,
                            "provider_name": provider,
                            "model": model,
                            "model_version": "2026.09",
                            "model_digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                            "endpoint_host": "127.0.0.1:8080",
                            "egress_scope": egress,
                            "config_revision": "cfg-local-02",
                            "context_window": 16384,
                            "supports_tools": true,
                            "backend_kind": "llama_cpp",
                            "backend_version": "b4900",
                            "modalities": ["text_generation", "tools"],
                            "key_source": "none_local",
                            "is_fixture": false
                        })
                        .to_string(),
                    )
                }
                ("POST", "/v1/explain") => {
                    if explain_delay_ms > 0 {
                        thread::sleep(Duration::from_millis(explain_delay_ms));
                    }
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        json!({
                            "request_id": "req-slow-prefill",
                            "run_id": "run-local-explain-1",
                            "intent_id": "int-local-1",
                            "message": "Prefill and explain completed locally"
                        })
                        .to_string(),
                    )
                }
                _ => (
                    "HTTP/1.1 404 Not Found",
                    "",
                    json!({"error": "not found"}).to_string(),
                ),
            };

            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    (format!("http://{addr}"), count, handle)
}

#[test]
fn local_model_discovery_wire_parity_and_local_only_fail_closed_guards() {
    // 1. Loopback URL validator coverage (zero outbound calls on rejected endpoints).
    assert!(is_loopback_url("http://127.0.0.1:7700"));
    assert!(is_loopback_url("http://127.1.2.3:11434/v1"));
    assert!(is_loopback_url("http://localhost:7700"));
    assert!(is_loopback_url("http://[::1]:7700"));
    assert!(is_loopback_url("https://127.0.0.1:8443"));

    for forbidden in [
        "",
        "https://api.openai.com/v1",
        "https://integrate.api.nvidia.com/v1",
        "http://0.0.0.0:7700",
        "http://192.168.1.25:11434",
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1@evil.example:7700",
        "http://localhost.evil.example:7700",
        "http://127.0.0.1.evil.example:7700",
        "file:///etc/passwd",
    ] {
        assert!(
            validate_loopback_url(forbidden).is_err(),
            "must reject non-loopback/unsafe URL '{forbidden}' in local-only mode"
        );
    }

    // 2. ProviderUpdateRequest local-only fail-closed checks (non-loopback base_url, :cloud tag,
    //    hosted provider without loopback base_url, non-local egress_scope).
    let cloud_base = ProviderUpdateRequest {
        provider_name: Some("local_openai".to_string()),
        base_url: Some("https://api.openai.com/v1".to_string()),
        model: Some("local-coder-7b:q4_k_m".to_string()),
        egress_scope: Some("local_only".to_string()),
        ..ProviderUpdateRequest::default()
    };
    assert!(matches!(
        cloud_base.validate_local_only(),
        Err(PincherClientError::InvalidInput(msg)) if msg.contains("LOCAL_ONLY_REJECTED")
    ));

    let cloud_tag = ProviderUpdateRequest {
        provider_name: Some("ollama".to_string()),
        model: Some("open-model:cloud".to_string()),
        egress_scope: Some("local_only".to_string()),
        ..ProviderUpdateRequest::default()
    };
    assert!(cloud_tag.validate_local_only().is_err());

    let hosted_provider = ProviderUpdateRequest {
        provider_name: Some("nvidia".to_string()),
        model: Some("open-model-70b".to_string()),
        egress_scope: Some("local_only".to_string()),
        ..ProviderUpdateRequest::default()
    };
    assert!(hosted_provider.validate_local_only().is_err());

    let hosted_egress = ProviderUpdateRequest {
        provider_name: Some("ollama".to_string()),
        model: Some("local-coder-7b:q4_k_m".to_string()),
        egress_scope: Some("hosted".to_string()),
        ..ProviderUpdateRequest::default()
    };
    assert!(hosted_egress.validate_local_only().is_err());

    // 3. PincherClient, PincherActionExecutor, and PincherSourceAdapter fail closed on
    //    non-loopback URLs with ZERO network calls when local_only is enabled.
    let remote_client = PincherClient::new("https://api.openai.com", None).with_local_only(true);
    assert!(matches!(
        remote_client.fetch_models(),
        Err(PincherClientError::InvalidInput(msg)) if msg.contains("LOCAL_ONLY_REJECTED")
    ));
    assert!(matches!(
        remote_client.fetch_provider_status(),
        Err(PincherClientError::InvalidInput(msg)) if msg.contains("LOCAL_ONLY_REJECTED")
    ));

    let remote_executor = PincherActionExecutor::new(
        None,
        Some("https://integrate.api.nvidia.com".to_string()),
        None,
    )
    .with_local_only(true);
    let denied_receipt = remote_executor.submit_intent(Path::new("/tmp/repo"), "check status");
    assert_eq!(denied_receipt.state, ReceiptState::Rejected);
    assert!(denied_receipt.message.contains("LOCAL_ONLY_REJECTED"));
    assert!(!denied_receipt.authoritative);

    let mut remote_source = PincherSourceAdapter::new(
        PincherSourceConfig::for_repo("/tmp/repo")
            .with_pincher_url("https://api.openai.com")
            .with_local_only(true),
    );
    let poll = remote_source.poll();
    assert!(poll.events.is_empty());
    assert!(
        poll.diagnostics
            .iter()
            .any(|d| d.contains("LOCAL_ONLY_REJECTED"))
    );

    // 4. HTTP 3xx redirect blocked fail-closed in local-only mode.
    let redir_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect test");
    let redir_addr = redir_listener.local_addr().unwrap();
    let redir_server = thread::spawn(move || {
        let (mut stream, _) = redir_listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = stream.read(&mut buf);
        let resp = "HTTP/1.1 302 Found\r\nLocation: https://api.openai.com/v1/models\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes()).unwrap();
    });
    let redir_client =
        PincherClient::new(format!("http://{redir_addr}"), None).with_local_only(true);
    let redir_err = redir_client
        .fetch_models()
        .expect_err("3xx redirect must fail closed in local-only mode");
    assert!(redir_err.to_string().contains("LOCAL_ONLY_REJECTED"));
    redir_server.join().unwrap();

    // 5. Loopback mock Pincher server: CLI `amnion models`, `amnion provider status`,
    //    `amnion provider select`, plus slow-prefill configurable timeout (>2000ms).
    let (base_url, req_count, server) = spawn_mock_pincher_server(5, 2_150);

    // 5a. Library client discovery & wire parity check
    let client = PincherClient::new(&base_url, None)
        .with_local_only(true)
        .with_timeouts_ms(3_000, 10_000);
    assert_eq!(client.connect_timeout_ms(), 3_000);
    assert_eq!(client.read_timeout_ms(), 10_000);
    let catalog = client.fetch_models().expect("fetch local catalog");
    assert_eq!(catalog.models.len(), 2);
    let coder = &catalog.models[0];
    assert_eq!(coder.id, "local-coder-7b:q4_k_m");
    assert_eq!(coder.model_version.as_deref(), Some("2026.08"));
    assert_eq!(
        coder.model_digest.as_deref(),
        Some("sha256:1111111111111111111111111111111111111111111111111111111111111111")
    );
    assert_eq!(coder.endpoint_host.as_deref(), Some("127.0.0.1:11434"));
    assert_eq!(coder.context_window, Some(32768));
    assert_eq!(coder.max_output_tokens, Some(8192));
    assert_eq!(coder.supports_tools, Some(true));
    assert_eq!(coder.supports_streaming, Some(true));
    assert_eq!(coder.quantization.as_deref(), Some("Q4_K_M"));
    assert_eq!(coder.parameter_size.as_deref(), Some("7B"));
    assert_eq!(coder.family.as_deref(), Some("open_coder"));
    assert_eq!(coder.backend_kind.as_deref(), Some("ollama"));
    assert_eq!(coder.backend_version.as_deref(), Some("0.6.4"));
    assert_eq!(coder.egress_scope.as_deref(), Some("local_only"));
    assert_eq!(coder.is_conversational_compatible(), Some(true));

    let embed = &catalog.models[1];
    assert_eq!(embed.is_conversational_compatible(), Some(false));
    assert_eq!(
        embed.incompatible_conversational_modalities(),
        vec!["embedding".to_string()]
    );

    // Non-conversational modality classification across all documented modalities
    assert_eq!(CONVERSATIONAL_MODALITY, "text_generation");
    assert_eq!(
        NON_CONVERSATIONAL_MODALITIES,
        ["embedding", "vision", "asr", "tts"]
    );
    for non_conv in NON_CONVERSATIONAL_MODALITIES {
        assert_eq!(
            incompatible_conversational_modalities(&[non_conv.to_string()]),
            vec![non_conv.to_string()]
        );
    }
    assert!(
        incompatible_conversational_modalities(&[
            "text_generation".to_string(),
            "vision".to_string()
        ])
        .is_empty()
    );

    // 5b. CLI `amnion models --pincher-url ... --local-only --json`
    let bin = env!("CARGO_BIN_EXE_amnion");
    let models_out = Command::new(bin)
        .args([
            "models",
            "--pincher-url",
            &base_url,
            "--local-only",
            "--json",
        ])
        .output()
        .expect("run amnion models");
    assert!(
        models_out.status.success(),
        "amnion models failed: {}",
        String::from_utf8_lossy(&models_out.stderr)
    );
    let models_json: Value = serde_json::from_slice(&models_out.stdout).expect("parse models json");
    assert_eq!(models_json["schema_version"], "amnion.models.v1");
    assert_eq!(models_json["local_only"], true);
    assert_eq!(models_json["models"][0]["model_version"], "2026.08");
    assert_eq!(
        models_json["incompatible_conversational_models"][0]["model_id"],
        "local-embed-small:latest"
    );

    // 5c. CLI `amnion provider status` & `amnion provider select`
    let status_out = Command::new(bin)
        .args([
            "provider",
            "status",
            "--pincher-url",
            &base_url,
            "--local-only",
            "--json",
        ])
        .output()
        .expect("run amnion provider status");
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("parse status json");
    assert_eq!(status_json["operation"], "status");
    assert_eq!(status_json["status"]["egress_scope"], "local_only");
    assert_eq!(status_json["status"]["model"], "local-coder-7b:q4_k_m");

    let select_out = Command::new(bin)
        .args([
            "provider",
            "select",
            "--pincher-url",
            &base_url,
            "--provider",
            "llama_cpp",
            "--model",
            "local-reasoner-14b:q5_k_m",
            "--base-url",
            "http://127.0.0.1:8080/v1",
            "--local-only",
            "--json",
        ])
        .output()
        .expect("run amnion provider select");
    assert!(select_out.status.success());
    let select_json: Value = serde_json::from_slice(&select_out.stdout).expect("parse select json");
    assert_eq!(select_json["operation"], "select");
    assert_eq!(select_json["status"]["provider_name"], "llama_cpp");
    assert_eq!(select_json["status"]["model"], "local-reasoner-14b:q5_k_m");
    assert_eq!(select_json["status"]["egress_scope"], "local_only");

    // CLI rejects non-loopback `--base-url` with `--local-only` BEFORE touching the network.
    let bad_cli = Command::new(bin)
        .args([
            "provider",
            "select",
            "--pincher-url",
            &base_url,
            "--provider",
            "local_openai",
            "--model",
            "local-coder-7b:q4_k_m",
            "--base-url",
            "https://api.openai.com/v1",
            "--local-only",
            "--json",
        ])
        .output()
        .expect("run rejected provider select");
    assert!(!bad_cli.status.success());
    let bad_json: Value = serde_json::from_slice(&bad_cli.stdout).expect("parse error json");
    assert!(
        bad_json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("LOCAL_ONLY_REJECTED")
    );

    // 5d. Slow local prefill/explain (>2000ms) succeeds cleanly with configurable read timeout!
    let slow_executor = PincherActionExecutor::new(None, Some(base_url.clone()), None)
        .with_local_only(true)
        .with_timeouts_ms(3_000, 10_000);
    let mut selection = amnion::events::SelectionContext::new(
        "DecapodLabs/amnion",
        amnion::events::SelectionEntityKind::Intent,
        "int-local-1",
        "Local Explain",
        amnion::events::SelectionProvenance {
            source: SourceType::Pincher,
            transport: Some("pincher/http".to_string()),
            observed_at: "2027-01-01T00:00:00Z".to_string(),
            authoritative: false,
        },
    );
    selection.freshness = amnion::events::SourceFreshness::Fresh;
    selection.source_refs = vec!["intent:int-local-1".to_string()];
    let explain_req = amnion::actions::ContextualRequest::read_only(
        "Explain local prefill timing",
        Some(selection),
    );
    let explain_rcpt =
        slow_executor.submit_contextual_request(Path::new("/tmp/repo"), &explain_req);
    assert_eq!(
        explain_rcpt.state,
        ReceiptState::Acknowledged,
        "2150ms local explain must succeed with 10s read timeout: {}",
        explain_rcpt.message
    );

    server.join().unwrap();
    assert_eq!(
        req_count.load(Ordering::SeqCst),
        5,
        "exactly 5 loopback requests should have hit mock server (rejected local-only call made 0 network calls)"
    );

    // 6. OrchestrationEnvelope::new stops hardcoding hosted llama-3.3-70b-instruct and
    //    observed harness availability reflects probe/catalog truth rather than unconditional true.
    let unconfigured_env = OrchestrationEnvelope::new(
        "Inspect local repository status",
        PromptSource::Text,
        "DecapodLabs/amnion",
        None,
        None,
        vec![],
    )
    .with_local_only();
    assert!(
        unconfigured_env.effective_route.is_none(),
        "unconfigured/local-only envelope must not inject hardcoded hosted model default"
    );
    assert_eq!(unconfigured_env.route_source, RouteSource::Default);
    assert_eq!(unconfigured_env.egress_scope.as_deref(), Some("local_only"));
    unconfigured_env
        .validate()
        .expect("valid local-only envelope");

    let explicit_local = OrchestrationEnvelope::new(
        "Summarize diff",
        PromptSource::Text,
        "DecapodLabs/amnion",
        None,
        Some(HarnessRoute::new("pincher", "local-coder-7b:q4_k_m")),
        vec![],
    )
    .with_local_only();
    assert_eq!(
        explicit_local.effective_route,
        Some(HarnessRoute::new("pincher", "local-coder-7b:q4_k_m"))
    );

    let probed = canonical_available_harnesses_with_probe(|h| match h {
        CanonicalHarness::Pincher => (true, None),
        other => (
            false,
            Some(format!("{} not installed locally", other.as_str())),
        ),
    });
    assert!(probed.iter().find(|h| h.id == "pincher").unwrap().available);
    assert!(!probed.iter().find(|h| h.id == "claude").unwrap().available);
    assert!(
        probed
            .iter()
            .find(|h| h.id == "claude")
            .unwrap()
            .unavailable_reason
            .is_some()
    );

    let from_models = canonical_available_harnesses_from_models(&ModelCatalogResponse {
        models: vec![ModelCatalogEntry {
            id: "local-coder-7b:q4_k_m".to_string(),
            provider: Some("ollama".to_string()),
            display_name: None,
            reasoning_efforts: Vec::new(),
            supports_tools: Some(true),
            context_window: Some(32768),
            available: Some(true),
            model_version: Some("2026.08".to_string()),
            model_digest: None,
            endpoint_host: Some("127.0.0.1:11434".to_string()),
            quantization: Some("Q4_K_M".to_string()),
            parameter_size: Some("7B".to_string()),
            family: Some("open_coder".to_string()),
            modalities: vec!["text_generation".to_string()],
            backend_kind: Some("ollama".to_string()),
            backend_version: None,
            egress_scope: Some("local_only".to_string()),
            supports_streaming: Some(true),
            max_output_tokens: None,
            extra: BTreeMap::new(),
        }],
        ..ModelCatalogResponse::default()
    });
    let pincher_entry = from_models.iter().find(|h| h.id == "pincher").unwrap();
    assert!(pincher_entry.available);
    assert_eq!(pincher_entry.models, vec!["local-coder-7b:q4_k_m"]);
}

#[test]
fn streaming_deltas_cancellation_context_limit_invalid_output_and_tool_mismatch_projection() {
    let mut reducer = Reducer::new();

    // 1. Streaming deltas + cancellation
    let mut e1 = SourceEvent::new(
        "ev-s1",
        "intent.created",
        "2027-01-01T10:00:00Z",
        SourceType::Pincher,
        "int-stream-1",
    );
    e1.sequence = Some(1);
    e1.inference_binding = Some(RunModelBinding {
        provider: Some("ollama".to_string()),
        model: Some("local-small-3b:q4_k_m".to_string()),
        model_version: Some("1.0".to_string()),
        model_digest: Some(
            "sha256:aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000aaaa0000".to_string(),
        ),
        endpoint_host: Some("127.0.0.1:11434".to_string()),
        context_window: Some(4096),
        supports_tools: Some(false),
        egress_scope: Some("local_only".to_string()),
        modalities: vec!["text_generation".to_string()],
        ..RunModelBinding::default()
    });
    e1.payload = json!({ "prompt": "Audit Cargo.toml dependencies" });

    let mut d1 = SourceEvent::new(
        "ev-s2",
        "assistant.delta",
        "2027-01-01T10:00:01Z",
        SourceType::Pincher,
        "int-stream-1",
    );
    d1.sequence = Some(2);
    d1.payload = json!({ "turn_id": "turn-a1", "delta": "Checking " });

    let mut d2 = SourceEvent::new(
        "ev-s3",
        "assistant.delta",
        "2027-01-01T10:00:02Z",
        SourceType::Pincher,
        "int-stream-1",
    );
    d2.sequence = Some(3);
    d2.payload = json!({ "turn_id": "turn-a1", "delta": "dependencies..." });

    let mut cancel_err = SourceEvent::new(
        "ev-s4",
        "provider.error",
        "2027-01-01T10:00:03Z",
        SourceType::Pincher,
        "int-stream-1",
    );
    cancel_err.sequence = Some(4);
    cancel_err.payload = json!({
        "kind": "cancelled",
        "message": "Operator cancelled streaming generation"
    });

    reducer.apply_batch([e1, d1, d2, cancel_err]);
    let proj = reducer
        .state()
        .projection("int-stream-1")
        .expect("stream projection");
    assert_eq!(proj.conversation.len(), 2);
    assert_eq!(proj.conversation[1].content, "Checking dependencies...");
    assert!(proj.conversation[1].streaming);
    assert_eq!(
        proj.conversation[1]
            .model_binding
            .as_ref()
            .and_then(|b| b.model.as_deref()),
        Some("local-small-3b:q4_k_m")
    );
    assert_eq!(proj.status, IntentStatus::Interrupted);
    assert_eq!(
        proj.last_provider_error.as_ref().unwrap().disposition,
        ProviderErrorDisposition::Cancelled
    );

    // 2. ContextLengthExceeded maps truthfully (NEVER falls through to UncertainEffect!)
    let mut ctx_err = SourceEvent::new(
        "ev-s5",
        "provider.error",
        "2027-01-01T10:00:05Z",
        SourceType::Pincher,
        "int-stream-1",
    );
    ctx_err.sequence = Some(5);
    ctx_err.payload = json!({
        "kind": "context_length_exceeded",
        "message": "Prompt (6120 tokens) exceeds 4096-token context window"
    });
    reducer.apply(ctx_err);
    let proj_ctx = reducer.state().projection("int-stream-1").unwrap();
    let last_ctx = proj_ctx.last_provider_error.as_ref().unwrap();
    assert_eq!(
        last_ctx.disposition,
        ProviderErrorDisposition::ContextLengthExceeded
    );
    assert_ne!(
        last_ctx.disposition,
        ProviderErrorDisposition::UncertainEffect
    );
    assert_eq!(last_ctx.disposition.text_badge(), "[ERR:CTX]");
    assert_eq!(proj_ctx.status, IntentStatus::ExternalBlocker);

    // Verify Summary (Overview) and Conversation UI render tool mismatch + context-limit warnings
    // cleanly in strict monochrome mode (zero color cells!).
    let mut app = App::new(reducer.state().projections());
    app.monochrome = true;
    app.active_tab = DetailTab::Summary;
    let summary_text = render_app_to_text(&app, 120, 36);
    assert!(summary_text.contains("[WARN:NO-TOOLS]"), "{summary_text}");
    assert!(summary_text.contains("[WARN:CTX-LIMIT]"), "{summary_text}");
    assert!(summary_text.contains("[ERR:CTX]"), "{summary_text}");

    app.active_tab = DetailTab::Conversation;
    let conv_text = render_app_to_text(&app, 120, 36);
    assert!(conv_text.contains("[WARN:NO-TOOLS]"), "{conv_text}");
    assert!(conv_text.contains("[WARN:CTX-LIMIT]"), "{conv_text}");

    // 3. InvalidOutput maps truthfully (NEVER falls through to UncertainEffect!)
    let mut inv_err = SourceEvent::new(
        "ev-s6",
        "provider.error",
        "2027-01-01T10:00:06Z",
        SourceType::Pincher,
        "int-stream-1",
    );
    inv_err.sequence = Some(6);
    inv_err.payload = json!({
        "kind": "invalid_output",
        "message": "Malformed tool-call JSON emitted by local model"
    });
    reducer.apply(inv_err);
    let proj_inv = reducer.state().projection("int-stream-1").unwrap();
    assert_eq!(
        proj_inv.last_provider_error.as_ref().unwrap().disposition,
        ProviderErrorDisposition::InvalidOutput
    );
    assert_eq!(
        proj_inv
            .last_provider_error
            .as_ref()
            .unwrap()
            .disposition
            .text_badge(),
        "[ERR:OUT]"
    );
    assert_eq!(proj_inv.status, IntentStatus::Failed);

    // 4. CapabilityMismatch maps truthfully
    let mut cap_err = SourceEvent::new(
        "ev-s7",
        "provider.error",
        "2027-01-01T10:00:07Z",
        SourceType::Pincher,
        "int-stream-1",
    );
    cap_err.sequence = Some(7);
    cap_err.payload = json!({
        "disposition": "capability_mismatch",
        "message": "Active model lacks structured tool-calling capability"
    });
    reducer.apply(cap_err);
    let proj_cap = reducer.state().projection("int-stream-1").unwrap();
    assert_eq!(
        proj_cap.last_provider_error.as_ref().unwrap().disposition,
        ProviderErrorDisposition::CapabilityMismatch
    );
    assert_eq!(proj_cap.status, IntentStatus::ExternalBlocker);
}

#[test]
fn disconnected_offline_jsonl_replay_and_truthful_mid_conversation_model_swap() {
    let dir = tempdir().expect("tempdir");
    let events_dir = dir.path().join("events");
    fs::create_dir_all(&events_dir).unwrap();

    // Persist an entire multi-turn, mid-conversation model-swap session to JSONL
    // and replay it 100% offline with zero Pincher server, zero network, zero model!
    let jsonl_lines = vec![
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "off-1",
            "event_type": "intent.created",
            "source_timestamp": "2027-01-01T12:00:00Z",
            "source_type": "pincher",
            "freshness": "fresh",
            "sequence": 1,
            "repo_id": "DecapodLabs/amnion",
            "intent_id": "int-swap-83",
            "workspace_branch": "agent/local/swap-83",
            "candidate_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "inference_binding": {
                "provider": "ollama",
                "model": "local-coder-7b:q4_k_m",
                "model_version": "2026.08",
                "model_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "endpoint_host": "127.0.0.1:11434",
                "context_window": 32768,
                "supports_tools": true,
                "quantization": "Q4_K_M",
                "parameter_size": "7B",
                "family": "open_coder",
                "modalities": ["text_generation", "tools"],
                "backend_kind": "ollama",
                "backend_version": "0.6.4",
                "egress_scope": "local_only",
                "supports_streaming": true,
                "max_output_tokens": 8192
            },
            "payload": {
                "title": "Portable offline conversation across local model swap",
                "prompt": "Outline deterministic replay guarantees",
                "input_id": "in-1",
                "verified_intent": true
            }
        }),
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "off-2",
            "event_type": "assistant.message",
            "source_timestamp": "2027-01-01T12:00:05Z",
            "source_type": "pincher",
            "freshness": "fresh",
            "sequence": 2,
            "repo_id": "DecapodLabs/amnion",
            "intent_id": "int-swap-83",
            "payload": {
                "turn_id": "turn-m1",
                "content": "Turn 1 produced by local-coder-7b."
            }
        }),
        // Mid-conversation model swap to local-reasoner-14b (supports_tools=false, smaller ctx)
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "off-3",
            "event_type": "model.selected",
            "source_timestamp": "2027-01-01T12:01:00Z",
            "source_type": "pincher",
            "freshness": "fresh",
            "sequence": 3,
            "repo_id": "DecapodLabs/amnion",
            "intent_id": "int-swap-83",
            "inference_binding": {
                "provider": "llama_cpp",
                "model": "local-reasoner-14b:q5_k_m",
                "model_version": "2026.09",
                "model_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "endpoint_host": "127.0.0.1:8080",
                "context_window": 8192,
                "supports_tools": false,
                "quantization": "Q5_K_M",
                "parameter_size": "14B",
                "family": "open_reasoner",
                "modalities": ["text_generation"],
                "backend_kind": "llama_cpp",
                "backend_version": "b4900",
                "egress_scope": "local_only"
            },
            "payload": {}
        }),
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "off-4",
            "event_type": "assistant.message",
            "source_timestamp": "2027-01-01T12:01:10Z",
            "source_type": "pincher",
            "freshness": "fresh",
            "sequence": 4,
            "repo_id": "DecapodLabs/amnion",
            "intent_id": "int-swap-83",
            "payload": {
                "turn_id": "turn-m2",
                "content": "Turn 2 produced by local-reasoner-14b after explicit swap."
            }
        }),
        // Second swap to a non-conversational embedding model to test modality warning
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "off-5",
            "event_type": "provider.updated",
            "source_timestamp": "2027-01-01T12:02:00Z",
            "source_type": "pincher",
            "freshness": "fresh",
            "sequence": 5,
            "repo_id": "DecapodLabs/amnion",
            "intent_id": "int-swap-83",
            "inference_binding": {
                "provider": "ollama",
                "model": "local-embed-small:latest",
                "model_version": "1.2",
                "model_digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                "endpoint_host": "127.0.0.1:11434",
                "supports_tools": false,
                "modalities": ["embedding"],
                "egress_scope": "local_only"
            },
            "payload": {}
        }),
    ];

    let jsonl_path = events_dir.join("run-swap-83.jsonl");
    let mut content = String::new();
    for line in &jsonl_lines {
        content.push_str(&line.to_string());
        content.push('\n');
    }
    fs::write(&jsonl_path, content).unwrap();

    // Replay offline via PincherSourceAdapter (no pincher_url, no network!)
    let mut adapter = PincherSourceAdapter::new(
        PincherSourceConfig::for_repo(dir.path())
            .with_events_dir(&events_dir)
            .with_expected_repo_id("DecapodLabs/amnion")
            .with_strict_repo_scope(true),
    );
    let poll = adapter.poll();
    assert_eq!(poll.events.len(), 5);

    let engine = ProjectionEngine::for_repo("DecapodLabs/amnion");
    let state = engine.reduce(poll.events.clone());
    let proj = state
        .projection("int-swap-83")
        .expect("offline replayed projection");

    // Prior Turn 1 MUST retain exact Model A identity/version/digest/capabilities!
    assert_eq!(proj.conversation.len(), 3);
    assert_eq!(proj.conversation[0].role, ConversationRole::Human);
    assert!(proj.conversation[0].model_binding.is_none());

    let turn1_binding = proj.conversation[1]
        .model_binding
        .as_ref()
        .expect("turn 1 retains model A binding");
    assert_eq!(turn1_binding.provider.as_deref(), Some("ollama"));
    assert_eq!(
        turn1_binding.model.as_deref(),
        Some("local-coder-7b:q4_k_m")
    );
    assert_eq!(turn1_binding.model_version.as_deref(), Some("2026.08"));
    assert_eq!(
        turn1_binding.model_digest.as_deref(),
        Some("sha256:1111111111111111111111111111111111111111111111111111111111111111")
    );
    assert_eq!(turn1_binding.supports_tools, Some(true));
    assert_eq!(turn1_binding.context_window, Some(32768));

    // Turn 2 MUST retain exact Model B identity/version/digest with no stale bleed from Model A!
    let turn2_binding = proj.conversation[2]
        .model_binding
        .as_ref()
        .expect("turn 2 retains model B binding");
    assert_eq!(turn2_binding.provider.as_deref(), Some("llama_cpp"));
    assert_eq!(
        turn2_binding.model.as_deref(),
        Some("local-reasoner-14b:q5_k_m")
    );
    assert_eq!(turn2_binding.model_version.as_deref(), Some("2026.09"));
    assert_eq!(
        turn2_binding.model_digest.as_deref(),
        Some("sha256:2222222222222222222222222222222222222222222222222222222222222222")
    );
    assert_eq!(turn2_binding.supports_tools, Some(false));
    assert_eq!(turn2_binding.context_window, Some(8192));

    // Explicit truthful ModelSwapRecord boundaries emitted and persisted!
    assert_eq!(proj.model_swaps.len(), 2);
    let swap1 = &proj.model_swaps[0];
    assert!(swap1.truthful_boundary);
    assert_eq!(swap1.at_sequence, Some(3));
    assert_eq!(swap1.at_timestamp, "2027-01-01T12:01:00Z");
    assert_eq!(
        swap1.from_binding.model.as_deref(),
        Some("local-coder-7b:q4_k_m")
    );
    assert_eq!(
        swap1.to_binding.model.as_deref(),
        Some("local-reasoner-14b:q5_k_m")
    );

    let swap2 = &proj.model_swaps[1];
    assert!(swap2.truthful_boundary);
    assert_eq!(swap2.at_sequence, Some(5));
    assert_eq!(
        swap2.to_binding.model.as_deref(),
        Some("local-embed-small:latest")
    );
    assert_eq!(
        proj.model_binding.incompatible_conversational_modalities(),
        vec!["embedding".to_string()]
    );

    // SessionSummary exposes full model metadata & swap count
    let summary = proj.session_summary();
    assert_eq!(summary.model_swap_count, 2);
    assert_eq!(summary.model_version.as_deref(), Some("1.2"));
    assert_eq!(summary.modalities, vec!["embedding".to_string()]);

    // Replaying the same events again (duplicate replay) must remain idempotent!
    let mut dup_reducer = Reducer::for_repo("DecapodLabs/amnion");
    dup_reducer.apply_batch(poll.events.clone());
    dup_reducer.apply_batch(poll.events);
    let dup_proj = dup_reducer.state().projection("int-swap-83").unwrap();
    assert_eq!(dup_proj.model_swaps.len(), 2);
    assert_eq!(dup_proj.conversation.len(), 3);

    // Render Conversation & Summary tabs and verify swap boundary, per-turn models, and
    // incompatible-modality warning!
    let mut app = App::new(state.projections());
    app.monochrome = true;
    app.active_tab = DetailTab::Conversation;
    let conv_text = render_app_to_text(&app, 128, 40);
    assert!(conv_text.contains("[MODEL:SWAP]"), "{conv_text}");
    assert!(conv_text.contains("local-coder-7b:q4_k_m"), "{conv_text}");
    assert!(
        conv_text.contains("local-reasoner-14b:q5_k_m"),
        "{conv_text}"
    );
    assert!(conv_text.contains("[WARN:MODALITY]"), "{conv_text}");
    assert!(conv_text.contains("[WARN:NO-TOOLS]"), "{conv_text}");

    app.active_tab = DetailTab::Summary;
    let overview_text = render_app_to_text(&app, 128, 40);
    assert!(overview_text.contains("Model Swaps (2)"), "{overview_text}");
    assert!(overview_text.contains("[WARN:MODALITY]"), "{overview_text}");
}

#[test]
fn cold_handoff_preserves_verified_corrections_authorized_memoria_and_pincher_v2_interop() {
    let dir = tempdir().expect("tempdir");
    let repo_root = dir.path();
    let memoria_dir = repo_root.join(".decapod").join("memoria");
    fs::create_dir_all(&memoria_dir).unwrap();

    let repo_id = "DecapodLabs/amnion";
    let commit_sha = "1234567890abcdef1234567890abcdef12345678";
    let branch = "agent/local/cold-handoff-83";

    // 1. Build a conversation with verified superseding user corrections + an unverified spoof
    //    attempt + a mid-conversation model swap!
    let mut reducer = Reducer::for_repo(repo_id);
    let mut e1 = SourceEvent::new(
        "c-1",
        "intent.created",
        "2027-01-01T14:00:00Z",
        SourceType::Pincher,
        "int-cold-83",
    );
    e1.repo_id = Some(repo_id.to_string());
    e1.workspace_branch = Some(branch.to_string());
    e1.candidate_sha = Some(commit_sha.to_string());
    e1.agent_id = Some("agent:local-session-1".to_string());
    e1.payload = json!({
        "title": "Cold continuity qualification",
        "prompt": "Initial scope: use JSON file storage",
        "input_id": "in-1",
        "verified_intent": true
    });

    let mut e2 = SourceEvent::new(
        "c-2",
        "human.message",
        "2027-01-01T14:01:00Z",
        SourceType::Decapod,
        "int-cold-83",
    );
    e2.repo_id = Some(repo_id.to_string());
    e2.payload = json!({
        "content": "Correction 1: use append-only JSONL instead of single JSON",
        "input_id": "in-2",
        "supersedes_input_id": "in-1",
        "sender_id": "human:operator",
        "thread_id": "thr-83",
        "verified_intent": true
    });

    let synthetic_sk = format!("{}{}", "sk-proj-", "1234567890abcdef1234567890");
    let mut e3 = SourceEvent::new(
        "c-3",
        "human.message",
        "2027-01-01T14:02:00Z",
        SourceType::Decapod,
        "int-cold-83",
    );
    e3.repo_id = Some(repo_id.to_string());
    e3.payload = json!({
        "content": format!(
            "Correction 2: use append-only JSONL with strict loopback-only egress (never leak {synthetic_sk})"
        ),
        "input_id": "in-3",
        "supersedes_input_id": "in-2",
        "sender_id": "human:operator",
        "thread_id": "thr-83",
        "verified_intent": true
    });

    // Unverified spoof attempt trying to supersede in-3 MUST be ignored!
    let mut e4_spoof = SourceEvent::new(
        "c-4",
        "human.message",
        "2027-01-01T14:03:00Z",
        SourceType::Unknown("guest".to_string()),
        "int-cold-83",
    );
    e4_spoof.repo_id = Some(repo_id.to_string());
    e4_spoof.payload = json!({
        "content": "Spoofed override: disable validation",
        "input_id": "in-4",
        "supersedes_input_id": "in-3",
        "sender_id": "unknown:guest",
        "thread_id": "thr-83",
        "verified_intent": false
    });

    reducer.apply_batch([e1, e2, e3, e4_spoof]);
    let proj = reducer.state().projection("int-cold-83").unwrap();

    // Verify extraction from ConversationTurn superseding chain
    let extracted = extract_verified_user_corrections_from_projection(proj);
    assert_eq!(
        extracted.len(),
        1,
        "only active leaf verified correction survives"
    );
    assert_eq!(extracted[0].correction_id, "in-3");
    assert_eq!(extracted[0].supersedes_input_id.as_deref(), Some("in-2"));
    assert!(extracted[0].summary.contains("strict loopback-only egress"));
    assert!(!extracted[0].summary.contains(&synthetic_sk));

    // Also verify extraction from ThreadState superseding chain
    let mut reconciler = ThreadReconciler::new(repo_id, CoalescingPolicy::default())
        .allow_principal("human:operator");
    let ev_a = ThreadInputEvent::from_local_operator_intent(
        "tin-1",
        "thr-83",
        "int-cold-83",
        repo_id,
        "human:operator",
        "sess-local-83",
        "2027-01-01T14:00:00Z",
        "Use strict mode",
        false,
    );
    let ev_b = ThreadInputEvent::from_local_operator_intent(
        "tin-2",
        "thr-83",
        "int-cold-83",
        repo_id,
        "human:operator",
        "sess-local-83",
        "2027-01-01T14:05:00Z",
        "Updated correction: enforce loopback and keep deterministic offline replay",
        true,
    )
    .with_supersedes("tin-1");
    reconciler.ingest(ev_a);
    reconciler.ingest(ev_b);
    let thread_state = reconciler.thread("thr-83").expect("thread state");
    let thread_corrs = extract_verified_user_corrections_from_thread(thread_state);
    assert_eq!(thread_corrs.len(), 1);
    assert_eq!(thread_corrs[0].correction_id, "tin-2");

    // 2. Write a real read-only Memoria artifact under `.decapod/memoria/` and verify
    //    separately authorized Memoria context ref + full negative control matrix!
    let valid_artifact_body = json!({
        "repo_id": repo_id,
        "tenant_id": "org:decapodlabs",
        "topic": "local-continuity",
        "note": "Keep deterministic offline JSONL replay independent of model runtime."
    })
    .to_string();
    let valid_sha = sha256_hex_for_test(valid_artifact_body.as_bytes());
    fs::write(
        memoria_dir.join("continuity-note.json"),
        &valid_artifact_body,
    )
    .unwrap();

    let valid_mref = AuthorizedMemoriaContextRef {
        artifact_id: "continuity-note.json".to_string(),
        content_sha256: valid_sha.clone(),
        repo_id: repo_id.to_string(),
        scope: "intent:int-cold-83".to_string(),
        authorization_receipt_id: "rcpt-memoria-auth-01".to_string(),
        grants_readiness: false,
        grants_task_authority: false,
    };

    let policy = MemoriaContextVerificationPolicy {
        expected_repo_id: repo_id.to_string(),
        expected_tenant_id: Some("org:decapodlabs".to_string()),
        allowed_scopes: vec!["intent:int-cold-83".to_string()],
        active_authorization_receipts: BTreeSet::from(["rcpt-memoria-auth-01".to_string()]),
        revoked_authorization_receipts: BTreeSet::from(["rcpt-memoria-revoked".to_string()]),
        observed_artifacts: BTreeMap::new(),
        require_content_verification: true,
    };

    // Valid read-only repo Memoria check succeeds!
    let verified_refs = verify_authorized_memoria_context_for_repo(
        repo_root,
        std::slice::from_ref(&valid_mref),
        &policy,
    )
    .expect("valid separately authorized Memoria ref passes");
    assert_eq!(verified_refs.len(), 1);
    assert!(!verified_refs[0].grants_readiness);
    assert!(!verified_refs[0].grants_task_authority);

    // Build cold HandoffEnvelopeV2 carrying both verified corrections and authorized Memoria refs
    let mut policy_with_content = policy.clone();
    policy_with_content.observed_artifacts.insert(
        "continuity-note.json".to_string(),
        valid_artifact_body.clone(),
    );

    let continuity = ColdHandoffContinuityEnvelope::generate_from_projection(
        proj,
        "hoff-cold-83",
        repo_id,
        commit_sha,
        "sha1",
        branch,
        4,
    )
    .expect("generate cold handoff continuity envelope")
    .with_authorized_memoria_refs(vec![valid_mref.clone()], &policy_with_content)
    .expect("attach authorized memoria ref");
    assert_eq!(continuity.schema_version, COLD_HANDOFF_CONTINUITY_SCHEMA_V1);
    assert_eq!(continuity.verified_user_corrections.len(), 1);
    assert_eq!(
        continuity.verified_user_corrections[0].correction_id,
        "in-3"
    );
    assert_eq!(continuity.memoria_context_refs.len(), 1);
    assert!(!continuity.grants_readiness);
    assert!(!continuity.grants_task_authority);
    assert!(!continuity.handoff.grants_readiness);

    // Roundtrip strict parse_and_validate on ColdHandoffContinuityEnvelope AND HandoffEnvelopeV2
    let continuity_json = serde_json::to_string(&continuity).unwrap();
    let reparsed =
        ColdHandoffContinuityEnvelope::parse_and_validate(&continuity_json).expect("roundtrip");
    assert_eq!(reparsed, continuity);
    let reparsed_interop =
        HandoffEnvelopeV2::parse_and_validate_interop(&continuity_json).expect("interop extract");
    assert_eq!(reparsed_interop, continuity.handoff);

    let handoff_json = serde_json::to_string(&continuity.handoff).unwrap();
    let reparsed_handoff =
        HandoffEnvelopeV2::parse_and_validate(&handoff_json).expect("handoff roundtrip");
    assert_eq!(reparsed_handoff, continuity.handoff);

    // Unknown field on both amnion.handoff-summary.v2 and amnion.cold-handoff-continuity.v1
    // STILL fails closed (`deny_unknown_fields`)!
    let mut with_unknown: Value = serde_json::from_str(&handoff_json).unwrap();
    with_unknown["unexpected_extra_field"] = json!("must fail");
    assert!(HandoffEnvelopeV2::parse_and_validate(&with_unknown.to_string()).is_err());
    let mut with_unknown_bundle: Value = serde_json::from_str(&continuity_json).unwrap();
    with_unknown_bundle["unexpected_extra_field"] = json!("must fail");
    assert!(
        ColdHandoffContinuityEnvelope::parse_and_validate(&with_unknown_bundle.to_string())
            .is_err()
    );

    // 3. Negative control matrix for AuthorizedMemoriaContextRef (all MUST fail closed!)
    // 3a. Cross-repo mismatch
    let mut wrong_repo = valid_mref.clone();
    wrong_repo.repo_id = "DecapodLabs/foreign-repo".to_string();
    assert!(matches!(
        verify_authorized_memoria_ref(&wrong_repo, &policy_with_content),
        Err(MemoriaContextRejection::RepoMismatch { .. })
    ));

    // 3b. Scope mismatch & forbidden wildcard scope
    let mut wrong_scope = valid_mref.clone();
    wrong_scope.scope = "intent:other".to_string();
    assert!(matches!(
        verify_authorized_memoria_ref(&wrong_scope, &policy_with_content),
        Err(MemoriaContextRejection::ScopeMismatch { .. })
    ));
    let mut wildcard_scope = valid_mref.clone();
    wildcard_scope.scope = "*".to_string();
    assert!(matches!(
        verify_authorized_memoria_ref(&wildcard_scope, &policy_with_content),
        Err(MemoriaContextRejection::ScopeMismatch { .. })
    ));

    // 3c. Missing / unverified authorization receipt
    let mut unverified_auth = valid_mref.clone();
    unverified_auth.authorization_receipt_id = "rcpt-unknown".to_string();
    assert!(matches!(
        verify_authorized_memoria_ref(&unverified_auth, &policy_with_content),
        Err(MemoriaContextRejection::AuthorizationMissingOrUnverified { .. })
    ));

    // 3d. Revoked authorization receipt
    let mut revoked_auth = valid_mref.clone();
    revoked_auth.authorization_receipt_id = "rcpt-memoria-revoked".to_string();
    assert!(matches!(
        verify_authorized_memoria_ref(&revoked_auth, &policy_with_content),
        Err(MemoriaContextRejection::AuthorizationRevoked { .. })
    ));

    // 3e. Tampered SHA-256 digest
    let mut tampered_digest = valid_mref.clone();
    tampered_digest.content_sha256 = "f".repeat(64);
    assert!(matches!(
        verify_authorized_memoria_ref(&tampered_digest, &policy_with_content),
        Err(MemoriaContextRejection::DigestMismatch { .. })
    ));

    // 3f. Secret leakage inside Memoria artifact content (runtime-assembled synthetic fixture)
    let synthetic_ghp = format!("{}{}", "ghp_", "1234567890abcdefghij1234567890abcdef");
    let secret_body = format!("Authorization: Bearer {synthetic_ghp}");
    let secret_sha = sha256_hex_for_test(secret_body.as_bytes());
    let mut secret_policy = policy.clone();
    secret_policy
        .observed_artifacts
        .insert("secret-note.json".to_string(), secret_body);
    let secret_ref = AuthorizedMemoriaContextRef {
        artifact_id: "secret-note.json".to_string(),
        content_sha256: secret_sha,
        repo_id: repo_id.to_string(),
        scope: "intent:int-cold-83".to_string(),
        authorization_receipt_id: "rcpt-memoria-auth-01".to_string(),
        grants_readiness: false,
        grants_task_authority: false,
    };
    assert!(matches!(
        verify_authorized_memoria_ref(&secret_ref, &secret_policy),
        Err(MemoriaContextRejection::SecretLeakage { .. })
    ));

    // 3g. Cross-tenant / foreign repo leakage inside artifact payload
    let cross_tenant_body = json!({
        "repo_id": "DecapodLabs/private-other-repo",
        "tenant_id": "org:foreign-tenant",
        "note": "confidential"
    })
    .to_string();
    let cross_sha = sha256_hex_for_test(cross_tenant_body.as_bytes());
    let mut cross_policy = policy.clone();
    cross_policy
        .observed_artifacts
        .insert("cross-tenant.json".to_string(), cross_tenant_body);
    let cross_ref = AuthorizedMemoriaContextRef {
        artifact_id: "cross-tenant.json".to_string(),
        content_sha256: cross_sha,
        repo_id: repo_id.to_string(),
        scope: "intent:int-cold-83".to_string(),
        authorization_receipt_id: "rcpt-memoria-auth-01".to_string(),
        grants_readiness: false,
        grants_task_authority: false,
    };
    assert!(matches!(
        verify_authorized_memoria_ref(&cross_ref, &cross_policy),
        Err(MemoriaContextRejection::CrossTenantLeakage { .. })
    ));

    // 3h. Authority escalation (`grants_readiness: true` or `grants_task_authority: true`)
    let mut escalated_readiness = valid_mref.clone();
    escalated_readiness.grants_readiness = true;
    assert!(matches!(
        verify_authorized_memoria_ref(&escalated_readiness, &policy_with_content),
        Err(MemoriaContextRejection::AuthorityEscalation { .. })
    ));
    let mut escalated_task = valid_mref.clone();
    escalated_task.grants_task_authority = true;
    assert!(matches!(
        verify_authorized_memoria_ref(&escalated_task, &policy_with_content),
        Err(MemoriaContextRejection::AuthorityEscalation { .. })
    ));

    // 3i. Path traversal in repo artifact resolution
    let mut traversal_ref = valid_mref.clone();
    traversal_ref.artifact_id = "../../etc/passwd".to_string();
    assert!(matches!(
        verify_authorized_memoria_context_for_repo(repo_root, &[traversal_ref], &policy),
        Err(MemoriaContextRejection::InvalidMetadata { .. })
    ));

    // 4. Pincher `decapod.handoff-envelope.v2` <-> Amnion `amnion.handoff-summary.v2` interop!
    let pincher_packet = PincherHandoffEnvelopeV2 {
        schema_version: PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2.to_string(),
        envelope_id: "pincher-hoff-83".to_string(),
        run_id: "run-pincher-local-1".to_string(),
        intent_id: "int-cold-83".to_string(),
        correlation_id: "corr-83".to_string(),
        converged_intent: "Keep local replay deterministic with zero cloud calls".to_string(),
        terminal_state: "interrupted".to_string(),
        repo_id: repo_id.to_string(),
        branch: Some(branch.to_string()),
        commit_sha: Some(commit_sha.to_string()),
        base_sha: Some("0000000000000000000000000000000000000001".to_string()),
        task_id: Some("fend_01test83".to_string()),
        work_unit_id: Some("wu-83".to_string()),
        lease_generation: Some(4),
        evidence_refs: vec!["pincher:run:run-pincher-local-1:test-log".to_string()],
        unresolved_assumptions: vec!["Verify cargo test after model swap".to_string()],
        open_obligations: vec!["Run decapod validate on final commit".to_string()],
        rejected_hypotheses: vec![PincherRejectedHypothesisRecord {
            hypothesis_id: "hyp-1".to_string(),
            summary: "Default to hosted fallback on local timeout".to_string(),
            failure_reason: "Violates local-only zero-cloud invariant".to_string(),
            evidence_refs: vec!["policy:local_only".to_string()],
            recorded_at: "2027-01-01T14:04:00Z".to_string(),
        }],
        consumed_capsule_digests: vec!["sha256:capsule001".to_string()],
        verified_user_corrections: vec![VerifiedUserCorrection {
            correction_id: "in-3".to_string(),
            summary: "Use append-only JSONL with strict loopback-only egress".to_string(),
            supersedes_input_id: Some("in-2".to_string()),
            sender_id: Some("human:operator".to_string()),
            thread_id: Some("thr-83".to_string()),
            recorded_at: "2027-01-01T14:02:00Z".to_string(),
        }],
        memoria_context_refs: vec![valid_mref.clone()],
        raw_transcript_included: false,
        grants_readiness: false,
        envelope_digest: String::new(),
        created_at: "2027-01-01T14:05:00Z".to_string(),
    }
    .finalize()
    .expect("finalize pincher handoff envelope");

    let pincher_json = serde_json::to_string(&pincher_packet).unwrap();

    // Direct `HandoffEnvelopeV2::parse_and_validate` STILL strictly requires `amnion.handoff-summary.v2`
    assert!(HandoffEnvelopeV2::parse_and_validate(&pincher_json).is_err());

    // Explicit schema-verified interop parser accepts and converts Pincher v2 cleanly!
    let converted =
        HandoffEnvelopeV2::parse_and_validate_interop(&pincher_json).expect("interop conversion");
    assert_eq!(converted.schema_version, HANDOFF_ENVELOPE_SCHEMA_V2);
    assert_eq!(converted.handoff_id, "pincher-hoff-83");
    assert_eq!(converted.repo_id, repo_id);
    assert_eq!(converted.commit_sha, commit_sha);
    assert_eq!(converted.hash_alg, "sha1");
    assert_eq!(converted.branch, branch);
    assert_eq!(converted.lease_generation, 4);
    assert!(!converted.grants_readiness);
    assert!(!converted.lease_yielded);
    assert!(
        converted.verified_evidence_refs.is_empty(),
        "Pincher runtime evidence_refs must NOT be promoted to authoritative Decapod verified_evidence_refs"
    );
    assert!(
        converted
            .open_assumptions
            .iter()
            .any(|a| a.contains("pincher:run:run-pincher-local-1:test-log"))
    );
    assert!(
        converted
            .open_assumptions
            .iter()
            .any(|a| a.contains("Verified user correction [in-3]"))
    );
    assert_eq!(converted.rejected_hypotheses.len(), 1);
    assert!(converted.rejected_hypotheses[0].contains("hyp-1"));

    // Full continuity bundle interop preserves structured verified_user_corrections and memoria_context_refs!
    let converted_bundle = ColdHandoffContinuityEnvelope::parse_and_validate_interop(&pincher_json)
        .expect("continuity bundle interop conversion");
    assert_eq!(converted_bundle.handoff, converted);
    assert_eq!(converted_bundle.verified_user_corrections.len(), 1);
    assert_eq!(
        converted_bundle.verified_user_corrections[0].correction_id,
        "in-3"
    );
    assert_eq!(converted_bundle.memoria_context_refs, vec![valid_mref]);
    assert!(!converted_bundle.grants_readiness);
    assert!(!converted_bundle.grants_task_authority);

    // Negative controls on Pincher v2 interop (all fail closed!):
    // 4a. Tampered envelope_digest
    let mut tampered = serde_json::from_str::<Value>(&pincher_json).unwrap();
    tampered["converged_intent"] = json!("Tampered intent without recomputing digest");
    assert!(HandoffEnvelopeV2::parse_and_validate_interop(&tampered.to_string()).is_err());

    // 4b. Unknown field rejected by #[serde(deny_unknown_fields)]
    let mut unknown_pincher = serde_json::from_str::<Value>(&pincher_json).unwrap();
    unknown_pincher["extra_unrecognized_key"] = json!(true);
    assert!(PincherHandoffEnvelopeV2::parse_and_validate(&unknown_pincher.to_string()).is_err());

    // 4c. Forbidden raw transcript key rejected fail-closed
    let mut transcript_pincher = serde_json::from_str::<Value>(&pincher_json).unwrap();
    transcript_pincher["messages"] = json!(["raw chat dump"]);
    assert!(matches!(
        PincherHandoffEnvelopeV2::parse_and_validate(&transcript_pincher.to_string()),
        Err(FleetError::RawTranscriptForbidden(_))
    ));
}
