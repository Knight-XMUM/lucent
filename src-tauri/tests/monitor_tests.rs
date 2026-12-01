use lucent_lib::gateway::{
    bind_loopback_with_fallback, build_router, gateway_socket_addr, AppState,
};
use lucent_lib::monitor::docker_probe::{
    parse_proc_net_tcp, ContainerInfo, ContainerTcpConn, DockerSnapshot,
};
use lucent_lib::monitor::net_rates::{parse_nettop_csv_line, NetRateTracker};
use lucent_lib::monitor::os_probe::{
    build_standalone_docker_groups, classify_canonical_app, is_tun_fake_ip,
    parse_lsof_tcp_output, stitch_pipeline_from_pid, ListenerOwner, RawTcpConn,
};
use lucent_lib::monitor::providers::update_detected_provider_label;
use lucent_lib::monitor::{
    BurstTracker, ChainHopAction, ChainHopActionKind, HopKind, MonitorSnapshot, ProtocolKind,
    RoutingProvider, UpsertProviderInput, LISTEN_ADDR,
};
use std::collections::{HashMap, HashSet};
use axum::body::Body;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::StreamExt;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tower::ServiceExt;

/// Spawns a real local mock upstream HTTP + SSE server strictly inside tests/.
async fn spawn_test_upstream() -> String {
    let app = Router::new()
        .route("/v1/chat/completions", post(upstream_openai_handler))
        .route("/v1/messages", post(upstream_anthropic_handler));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral loopback upstream");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{}", addr)
}

async fn upstream_openai_handler(headers: HeaderMap, body: Bytes) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let is_stream = body_json
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if is_stream {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<Bytes, std::io::Error>>();
        tokio::spawn(async move {
            let chunks = [
                format!(
                    "data: {{\"id\":\"chatcmpl-1\",\"auth\":\"{}\",\"delta\":\"hello \"}}\n\n",
                    auth
                ),
                "data: {\"id\":\"chatcmpl-1\",\"delta\":\"world\"}\n\n".to_string(),
                "data: [DONE]\n\n".to_string(),
            ];
            for c in chunks {
                let _ = tx.send(Ok(Bytes::from(c)));
            }
        });

        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream; charset=utf-8")
            .body(Body::from_stream(UnboundedReceiverStream::new(rx)))
            .unwrap();
    }

    Json(serde_json::json!({
        "echoAuth": auth,
        "echoBody": body_json
    }))
    .into_response()
}

async fn upstream_anthropic_handler(headers: HeaderMap, body: Bytes) -> Response {
    let api_key = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let version = headers
        .get("anthropic-version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();

    Json(serde_json::json!({
        "echoApiKey": api_key,
        "echoVersion": version,
        "echoModel": body_json.get("model").cloned().unwrap_or_default()
    }))
    .into_response()
}

#[tokio::test]
async fn test_transparent_openai_json_and_sse_passthrough() {
    let upstream_base = spawn_test_upstream().await;
    let state = Arc::new(AppState::for_test());

    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "test-openai".to_string(),
            name: "Test OpenAI".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: upstream_base.clone(),
            is_default: false,
            block_on_secret: false,
        })
        .expect("register test-openai");

    let router = build_router(state.clone());

    // 1. JSON pass-through with Authorization header & model extraction
    let req_body = serde_json::json!({
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "ping"}]
    })
    .to_string();
    let req_len = req_body.len() as u64;

    let req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/test-openai/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", "Bearer sk-test-passthrough-key-0001")
        .body(Body::from(req_body.clone()))
        .unwrap();

    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let resp_json: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(
        resp_json.get("echoAuth").and_then(|v| v.as_str()),
        Some("Bearer sk-test-passthrough-key-0001")
    );
    assert_eq!(
        resp_json
            .get("echoBody")
            .and_then(|b| b.get("model"))
            .and_then(|m| m.as_str()),
        Some("gpt-4o-mini")
    );

    // 2. Streaming SSE pass-through
    let sse_req_body = serde_json::json!({
        "model": "gpt-4o-mini",
        "stream": true,
        "messages": [{"role": "user", "content": "stream test"}]
    })
    .to_string();

    let sse_req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/test-openai/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", "Bearer sk-test-sse-key-0002")
        .body(Body::from(sse_req_body))
        .unwrap();

    let sse_resp = router.clone().oneshot(sse_req).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let sse_bytes = axum::body::to_bytes(sse_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let sse_text = String::from_utf8_lossy(&sse_bytes);
    assert!(sse_text.contains("Bearer sk-test-sse-key-0002"));
    assert!(sse_text.contains("hello "));
    assert!(sse_text.contains("world"));
    assert!(sse_text.contains("data: [DONE]"));

    // Allow spawned stream completion updater to record final resp_bytes
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let snap = state.snapshot();
    assert_eq!(snap.listen_addr, LISTEN_ADDR);
    assert_eq!(snap.recent_traffic.len(), 2);

    let latest = &snap.recent_traffic[0];
    assert_eq!(latest.provider_slug, "test-openai");
    assert_eq!(latest.model.as_deref(), Some("gpt-4o-mini"));
    assert_eq!(latest.status, 200);
    assert_eq!(latest.resp_bytes, sse_bytes.len() as u64);
    assert!(!latest.blocked);

    let first = &snap.recent_traffic[1];
    assert_eq!(first.req_bytes, req_len);
    assert_eq!(first.resp_bytes, resp_bytes.len() as u64);

    // Zero API key or request body leakage in MonitorSnapshot JSON
    let snap_json = serde_json::to_string(&snap).unwrap();
    assert!(!snap_json.contains("sk-test-passthrough-key-0001"));
    assert!(!snap_json.contains("sk-test-sse-key-0002"));
}

#[tokio::test]
async fn test_transparent_anthropic_and_readonly_flags_vs_optional_block() {
    let upstream_base = spawn_test_upstream().await;
    let state = Arc::new(AppState::for_test());

    // 1. Default blockOnSecret = false: passes through verbatim AND records read-only flag
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "test-anthropic".to_string(),
            name: "Test Anthropic".to_string(),
            protocol: ProtocolKind::Anthropic,
            upstream_url: upstream_base.clone(),
            is_default: false,
            block_on_secret: false,
        })
        .expect("register test-anthropic");

    let router = build_router(state.clone());
    let body_with_pem = serde_json::json!({
        "model": "claude-sonnet-4-20250514",
        "messages": [{
            "role": "user",
            "content": "-----BEGIN OPENSSH PRIVATE KEY-----\ntest"
        }]
    })
    .to_string();

    let req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/test-anthropic/v1/messages")
        .header("content-type", "application/json")
        .header("x-api-key", "sk-ant-test-key-123456")
        .header("anthropic-version", "2023-06-01")
        .body(Body::from(body_with_pem.clone()))
        .unwrap();

    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let resp_json: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(
        resp_json.get("echoApiKey").and_then(|v| v.as_str()),
        Some("sk-ant-test-key-123456")
    );
    assert_eq!(
        resp_json.get("echoVersion").and_then(|v| v.as_str()),
        Some("2023-06-01")
    );

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let snap = state.snapshot();
    assert_eq!(snap.recent_traffic.len(), 1);
    assert_eq!(snap.recent_traffic[0].status, 200);
    assert!(!snap.recent_traffic[0].blocked);
    assert!(snap.recent_traffic[0]
        .flags
        .contains(&"private_key_pattern".to_string()));

    // 2. Now enable blockOnSecret = true and assert HTTP 403 block
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "test-anthropic".to_string(),
            name: "Test Anthropic".to_string(),
            protocol: ProtocolKind::Anthropic,
            upstream_url: upstream_base,
            is_default: false,
            block_on_secret: true,
        })
        .expect("update block_on_secret");

    let blocked_req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/test-anthropic/v1/messages")
        .header("content-type", "application/json")
        .header("x-api-key", "sk-ant-test-key-123456")
        .header("anthropic-version", "2023-06-01")
        .body(Body::from(body_with_pem))
        .unwrap();

    let blocked_resp = router.oneshot(blocked_req).await.unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::FORBIDDEN);

    let snap2 = state.snapshot();
    assert_eq!(snap2.recent_traffic.len(), 2);
    assert!(snap2.recent_traffic[0].blocked);
    assert_eq!(snap2.recent_traffic[0].status, 403);

    // Zero API key or raw private key header persisted in snapshot JSON
    let snap_json = serde_json::to_string(&snap2).unwrap();
    assert!(!snap_json.contains("sk-ant-test-key-123456"));
    assert!(!snap_json.contains("BEGIN OPENSSH PRIVATE KEY"));
}

#[test]
fn test_lsof_parser_handles_spaces_and_filters_closed_and_listen() {
    let sample = "\
COMMAND          PID        USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
Cursor Helper   4321 alice   42u  IPv4 0x1234567890abcdef      0t0  TCP 192.168.1.5:55102->160.79.104.10:443 (ESTABLISHED)
node            5678 alice   19u  IPv4 0xabcdef1234567890      0t0  TCP 127.0.0.1:54321->127.0.0.1:3425 (ESTABLISHED)
Gemini          80193 alice  21u  IPv4 0x1111222233334444      0t0  TCP 127.0.0.1:51234->127.0.0.1:59999 (CLOSED)
DeepSeek        97484 alice  22u  IPv4 0x2222333344445555      0t0  TCP 198.18.0.1:58929->198.18.0.27:443 (CLOSE_WAIT)
DeepSeek        97484 alice  23u  IPv4 0x3333444455556666      0t0  TCP 198.18.0.1:58930->198.18.0.27:443 (TIME_WAIT)
ollama          9012 alice    7u  IPv4 0x0987654321fedcba      0t0  TCP 127.0.0.1:11434 (LISTEN)
";
    let conns = parse_lsof_tcp_output(sample, 99999);
    assert_eq!(conns.len(), 2);
    assert_eq!(conns[0].pid, 4321);
    assert_eq!(conns[0].remote_addr, "160.79.104.10:443");
    assert_eq!(conns[1].pid, 5678);
    assert_eq!(conns[1].remote_addr, "127.0.0.1:3425");
}

#[test]
fn test_only_active_endpoints_and_detected_provider_label() {
    // Fresh state with 0 connections and 0 routed requests must have 0 endpoints (no unused preset clutter)
    let state = AppState::for_test();
    let snap = state.snapshot();
    assert!(
        snap.endpoints.is_empty(),
        "unused 0-conn/0-req preset providers must not appear in snapshot.endpoints"
    );
    assert!(!snap.providers.is_empty());

    // Third-party ANTHROPIC_BASE_URL must rename preset label to reflect real detected host
    let mut prov = RoutingProvider {
        id: "prov:anthropic".to_string(),
        slug: "anthropic".to_string(),
        name: "Anthropic Official".to_string(),
        protocol: ProtocolKind::Anthropic,
        upstream_url: "https://api.deepseek.com/anthropic".to_string(),
        local_base_url: "http://127.0.0.1:3425/p/anthropic".to_string(),
        is_default: true,
        enabled: true,
        block_on_secret: false,
        auto_detected_source: Some("~/.claude/settings.json".to_string()),
    };
    update_detected_provider_label(&mut prov, "https://api.deepseek.com/anthropic");
    assert_eq!(prov.name, "Anthropic API (api.deepseek.com)");
}

#[tokio::test]
async fn test_loopback_port_fallback_and_dynamic_listen_addr() {
    // Occupy an ephemeral loopback port, then verify bind_loopback_with_fallback picks the next port
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let max_port = occupied_port.saturating_add(10);

    let (_listener, bound_addr) = bind_loopback_with_fallback(occupied_port, max_port)
        .await
        .expect("fallback bind succeeds");
    assert!(bound_addr.ip().is_loopback());
    assert_ne!(bound_addr.port(), occupied_port);
    assert!(bound_addr.port() > occupied_port && bound_addr.port() <= max_port);

    let state = AppState::for_test();
    state.set_listen_addr(bound_addr.to_string());
    let snap = state.snapshot();
    assert_eq!(snap.listen_addr, bound_addr.to_string());
    assert!(snap
        .providers
        .iter()
        .all(|p| p.local_base_url == format!("http://{}/p/{}", bound_addr, p.slug)));
}

#[test]
fn test_loopback_only_and_zero_v01_buzzwords() {
    let addr = gateway_socket_addr();
    assert!(addr.ip().is_loopback());
    assert_eq!(addr.to_string(), "127.0.0.1:3425");

    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(!files.is_empty());

    let wildcard = ["0", ".", "0", ".", "0", ".", "0"].concat();
    let banned_v01_terms = [
        ["脱", "敏"].concat(),
        ["替", "身"].concat(),
        ["照", "妖", "镜"].concat(),
        ["演", "练"].concat(),
        ["靶", "场"].concat(),
    ];

    for file in files {
        let content = fs::read_to_string(&file).expect("read rs");
        assert!(
            !content.contains(&wildcard),
            "Wildcard bind found in {}",
            file.display()
        );
        for term in &banned_v01_terms {
            assert!(
                !content.contains(term.as_str()),
                "Legacy v0.1 buzzword '{}' found in {}",
                term,
                file.display()
            );
        }
    }
}

#[test]
fn test_nettop_csv_parser_and_rate_delta_calculation() {
    assert_eq!(parse_nettop_csv_line(""), None);
    assert_eq!(parse_nettop_csv_line(",bytes_in,bytes_out,"), None);
    assert_eq!(
        parse_nettop_csv_line("Gemini.80193,1000,2000,"),
        Some((80193, 1000, 2000))
    );
    assert_eq!(
        parse_nettop_csv_line("com.apple.WebKit.12345,5000,6000,"),
        Some((12345, 5000, 6000))
    );
    assert_eq!(
        parse_nettop_csv_line("Cursor Helper.4321,128,256,"),
        Some((4321, 128, 256))
    );

    let mut tracker = NetRateTracker::new();
    let t0 = Instant::now();
    tracker.record_sample(80193, 1_000, 2_000, t0);
    let snap0 = tracker.snapshot(t0);
    assert_eq!(snap0[&80193].rx_bytes_per_sec, 0);
    assert_eq!(snap0[&80193].tx_bytes_per_sec, 0);
    assert_eq!(snap0[&80193].total_rx_bytes, 1_000);
    assert_eq!(snap0[&80193].total_tx_bytes, 2_000);

    let t1 = t0 + Duration::from_secs(1);
    tracker.record_sample(80193, 6_000, 4_500, t1);
    let snap1 = tracker.snapshot(t1);
    assert_eq!(snap1[&80193].rx_bytes_per_sec, 5_000);
    assert_eq!(snap1[&80193].tx_bytes_per_sec, 2_500);
    assert_eq!(snap1[&80193].total_rx_bytes, 6_000);
    assert_eq!(snap1[&80193].total_tx_bytes, 4_500);

    // After >2.5s without updates, instantaneous B/s decays to 0 while totals remain
    let t_stale = t1 + Duration::from_secs(3);
    let snap_stale = tracker.snapshot(t_stale);
    assert_eq!(snap_stale[&80193].rx_bytes_per_sec, 0);
    assert_eq!(snap_stale[&80193].tx_bytes_per_sec, 0);
    assert_eq!(snap_stale[&80193].total_rx_bytes, 6_000);
    assert_eq!(snap_stale[&80193].total_tx_bytes, 4_500);
}

#[tokio::test]
async fn test_realtime_sse_events_push_in_flight_to_completed() {
    // 1. Spawn a slow streaming upstream (2 chunks separated by 200ms)
    let slow_upstream = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<Bytes, std::io::Error>>();
            tokio::spawn(async move {
                let _ = tx.send(Ok(Bytes::from("data: {\"delta\":\"chunk1\"}\n\n")));
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = tx.send(Ok(Bytes::from("data: {\"delta\":\"chunk2\"}\n\n")));
                let _ = tx.send(Ok(Bytes::from("data: [DONE]\n\n")));
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream; charset=utf-8")
                .body(Body::from_stream(UnboundedReceiverStream::new(rx)))
                .unwrap()
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, slow_upstream).await;
    });

    // 2. Spawn our real monitor router on an ephemeral loopback port
    let state = Arc::new(AppState::for_test());
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "test-stream".to_string(),
            name: "Test Stream".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: format!("http://{}", up_addr),
            is_default: false,
            block_on_secret: false,
        })
        .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    state.set_listen_addr(gw_addr.to_string());
    let gw_app = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gw_app).await;
    });

    // 3. Connect SSE subscriber to GET /_monitor/events
    let client = reqwest::Client::new();
    let sse_resp = client
        .get(format!("http://{}/_monitor/events", gw_addr))
        .send()
        .await
        .expect("connect /_monitor/events");
    assert_eq!(sse_resp.status(), StatusCode::OK);

    let mut sse_stream = sse_resp.bytes_stream();

    // Read initial snapshot event emitted immediately on connect
    let mut seen_initial = false;
    let mut seen_in_flight = false;
    let mut seen_completed = false;

    // Trigger routed streaming request in background after SSE is subscribed
    let req_client = client.clone();
    let req_task = tokio::spawn(async move {
        let resp = req_client
            .post(format!(
                "http://{}/p/test-stream/v1/chat/completions",
                gw_addr
            ))
            .header("content-type", "application/json")
            .body(r#"{"model":"gpt-4o","stream":true}"#)
            .send()
            .await
            .expect("send routed stream");
        assert_eq!(resp.status(), StatusCode::OK);
        let full = resp.text().await.unwrap();
        assert!(full.contains("chunk1"));
        assert!(full.contains("chunk2"));
    });

    let mut buf = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);

    while Instant::now() < deadline && !(seen_initial && seen_in_flight && seen_completed) {
        let next = tokio::time::timeout(Duration::from_secs(2), sse_stream.next()).await;
        let Ok(Some(Ok(chunk))) = next else {
            break;
        };
        buf.push_str(&String::from_utf8_lossy(&chunk));

        while let Some(pos) = buf.find("\n\n") {
            let block = buf[..pos].to_string();
            buf.drain(..pos + 2);
            for line in block.lines() {
                if let Some(json_str) = line.strip_prefix("data: ") {
                    if let Ok(snap) = serde_json::from_str::<MonitorSnapshot>(json_str) {
                        if snap.recent_traffic.is_empty() {
                            seen_initial = true;
                        } else if let Some(rec) = snap.recent_traffic.first() {
                            if rec.in_flight && snap.in_flight_count >= 1 {
                                seen_in_flight = true;
                            } else if !rec.in_flight
                                && snap.in_flight_count == 0
                                && rec.status == 200
                                && rec.resp_bytes > 0
                            {
                                seen_completed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    req_task.await.unwrap();
    assert!(seen_initial, "expected initial SSE snapshot on connect");
    assert!(seen_in_flight, "expected live inFlight=true SSE push");
    assert!(seen_completed, "expected live inFlight=false completed SSE push");
}

#[test]
fn test_canonical_app_grouping_and_tun_fake_ip_detection() {
    assert_eq!(
        classify_canonical_app("DeepSeek Harness Helper", ""),
        Some((
            "app:deepseek-harness".to_string(),
            "DeepSeek Harness".to_string()
        ))
    );
    assert_eq!(
        classify_canonical_app("agy", "/Applications/Gemini.app/Contents/Helpers/agy"),
        Some(("app:gemini".to_string(), "Gemini (Antigravity)".to_string()))
    );
    assert_eq!(
        classify_canonical_app("magpie-bun", ""),
        Some(("app:magpie".to_string(), "Magpie".to_string()))
    );
    assert_eq!(
        classify_canonical_app("DoubaoIme", ""),
        Some(("app:doubao".to_string(), "Doubao".to_string()))
    );

    assert!(is_tun_fake_ip("198.18.0.27:443"));
    assert!(is_tun_fake_ip("198.19.255.1:443"));
    assert!(!is_tun_fake_ip("142.250.190.78:443"));
    assert!(!is_tun_fake_ip("127.0.0.1:3425"));
}

#[test]
fn test_4hop_host_to_relay_to_docker_to_external_and_ignore_same_pid_ipc() {
    // App PID 100 -> 127.0.0.1:3425 (LISTEN by Magpie PID 200) -> 127.0.0.1:3000 (Docker one-api) -> External 1.2.3.4:443
    // Plus same-PID internal IPC: PID 100 -> 127.0.0.1:9999 (LISTEN by PID 100) which MUST be ignored!
    let raw_conns = vec![
        RawTcpConn {
            pid: 100,
            local_addr: "127.0.0.1:50001".to_string(),
            remote_addr: "127.0.0.1:3425".to_string(),
            state: "ESTABLISHED".to_string(),
        },
        RawTcpConn {
            pid: 100,
            local_addr: "127.0.0.1:50002".to_string(),
            remote_addr: "127.0.0.1:9999".to_string(),
            state: "ESTABLISHED".to_string(),
        },
        RawTcpConn {
            pid: 200,
            local_addr: "127.0.0.1:50010".to_string(),
            remote_addr: "127.0.0.1:3000".to_string(),
            state: "ESTABLISHED".to_string(),
        },
    ];

    let mut listeners = HashMap::new();
    listeners.insert(
        3425,
        ListenerOwner {
            pid: 200,
            proc_name: "magpie".to_string(),
            bind_addr: "127.0.0.1:3425".to_string(),
            port: 3425,
        },
    );
    listeners.insert(
        9999,
        ListenerOwner {
            pid: 100,
            proc_name: "Claude".to_string(),
            bind_addr: "127.0.0.1:9999".to_string(),
            port: 9999,
        },
    );

    let one_api = ContainerInfo {
        id: "a1b2c3d4e5f60000".to_string(),
        short_id: "a1b2c3d4e5f6".to_string(),
        name: "one-api".to_string(),
        image: "justsong/one-api:latest".to_string(),
        paused: false,
        compose_project: Some("llm-stack".to_string()),
        host_ports: HashMap::from([(3000, 3000)]),
        networks: HashMap::from([("llm-net".to_string(), "172.18.0.5".to_string())]),
        primary_network: Some("llm-net".to_string()),
        primary_ip: Some("172.18.0.5".to_string()),
        is_ai_related: true,
        active_tcp_conns: vec![ContainerTcpConn {
            local_ip: "172.18.0.5".to_string(),
            local_port: 44122,
            remote_ip: "1.2.3.4".to_string(),
            remote_port: 443,
        }],
    };
    let docker_snap = DockerSnapshot {
        available: true,
        containers: vec![one_api],
        host_port_to_container: HashMap::from([(3000, "a1b2c3d4e5f6".to_string())]),
        ip_to_container: HashMap::from([("172.18.0.5".to_string(), "a1b2c3d4e5f6".to_string())]),
        by_id: HashMap::from([("a1b2c3d4e5f6".to_string(), 0)]),
    };

    let mut attached = HashSet::new();
    let blocks = stitch_pipeline_from_pid(
        "app:claude",
        100,
        "Claude",
        false,
        &raw_conns,
        &listeners,
        &docker_snap,
        &HashSet::new(),
        &HashSet::new(),
        &HashMap::new(),
        "127.0.0.1:3426", // Our router is on :3426, so :3425 is Magpie relay
        "deepseek",
        &mut attached,
    );

    // Must produce exactly 1 pipeline (same-PID IPC on :9999 was ignored) with 4 hops
    assert_eq!(blocks.len(), 1);
    let blk = &blocks[0];
    assert!(blk.has_docker_hop);
    assert_eq!(blk.hop_count, 4);
    assert_eq!(blk.hops[0].kind, HopKind::HostProcess);
    assert_eq!(blk.hops[1].kind, HopKind::LocalRelay);
    assert_eq!(blk.hops[2].kind, HopKind::DockerContainer);
    assert_eq!(blk.hops[3].kind, HopKind::RemoteEndpoint);
    assert_eq!(blk.final_target, "1.2.3.4:443");
    assert!(blk.hops[2]
        .probe_env_hint
        .as_deref()
        .unwrap_or("")
        .contains("host.docker.internal:3426/p/deepseek"));
}

#[test]
fn test_proc_net_tcp_hex_parser_and_inter_container_chain() {
    // 172.18.0.2 = 020012AC, 172.18.0.3:5001 = 030012AC:1389 (st=01 ESTABLISHED)
    // 1.2.3.4:443 = 04030201:01BB (st=01 ESTABLISHED)
    // LISTEN row (st=0A) must be ignored
    let proc_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 020012AC:C350 030012AC:1389 01 00000000:00000000 00:00000000 00000000     0        0 12345
   1: 020012AC:1388 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346
";
    let web_conns = parse_proc_net_tcp(proc_tcp);
    assert_eq!(web_conns.len(), 1);
    assert_eq!(web_conns[0].local_ip, "172.18.0.2");
    assert_eq!(web_conns[0].remote_ip, "172.18.0.3");
    assert_eq!(web_conns[0].remote_port, 5001);

    let api_proc_tcp = "\
  sl  local_address rem_address   st
   0: 030012AC:D000 04030201:01BB 01
";
    let api_conns = parse_proc_net_tcp(api_proc_tcp);
    assert_eq!(api_conns.len(), 1);
    assert_eq!(api_conns[0].remote_ip, "1.2.3.4");
    assert_eq!(api_conns[0].remote_port, 443);

    // Stitch standalone Docker Compose stack: dify-web -> dify-api -> 1.2.3.4:443
    let dify_web = ContainerInfo {
        id: "web1111111110000".to_string(),
        short_id: "web111111111".to_string(),
        name: "dify-web".to_string(),
        image: "langgenius/dify-web:latest".to_string(),
        paused: false,
        compose_project: Some("dify".to_string()),
        host_ports: HashMap::from([(8080, 3000)]),
        networks: HashMap::from([("dify-net".to_string(), "172.18.0.2".to_string())]),
        primary_network: Some("dify-net".to_string()),
        primary_ip: Some("172.18.0.2".to_string()),
        is_ai_related: true,
        active_tcp_conns: web_conns,
    };
    let dify_api = ContainerInfo {
        id: "api2222222220000".to_string(),
        short_id: "api222222222".to_string(),
        name: "dify-api".to_string(),
        image: "langgenius/dify-api:latest".to_string(),
        paused: false,
        compose_project: Some("dify".to_string()),
        host_ports: HashMap::new(),
        networks: HashMap::from([("dify-net".to_string(), "172.18.0.3".to_string())]),
        primary_network: Some("dify-net".to_string()),
        primary_ip: Some("172.18.0.3".to_string()),
        is_ai_related: true,
        active_tcp_conns: api_conns,
    };

    let docker_snap = DockerSnapshot {
        available: true,
        containers: vec![dify_web, dify_api],
        host_port_to_container: HashMap::from([(8080, "web111111111".to_string())]),
        ip_to_container: HashMap::from([
            ("172.18.0.2".to_string(), "web111111111".to_string()),
            ("172.18.0.3".to_string(), "api222222222".to_string()),
        ]),
        by_id: HashMap::from([
            ("web111111111".to_string(), 0),
            ("api222222222".to_string(), 1),
        ]),
    };

    let stacks = build_standalone_docker_groups(
        &docker_snap,
        &HashSet::new(),
        &HashSet::new(),
        &HashSet::new(),
        "127.0.0.1:3425",
        "deepseek",
    );
    assert_eq!(stacks.len(), 1);
    assert!(stacks[0].is_docker_stack);
    assert_eq!(stacks[0].name, "Docker · dify");
    let blk = &stacks[0].pipeline_blocks[0];
    assert_eq!(blk.hop_count, 3);
    assert_eq!(blk.hops[0].kind, HopKind::DockerContainer);
    assert_eq!(blk.hops[1].kind, HopKind::DockerContainer);
    assert_eq!(blk.hops[2].kind, HopKind::RemoteEndpoint);
    assert_eq!(blk.final_target, "1.2.3.4:443");
}

#[tokio::test]
async fn test_router_block_target_403_and_restore() {
    let upstream_base = spawn_test_upstream().await;
    let state = Arc::new(AppState::for_test());

    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "test-blockable".to_string(),
            name: "Test Blockable".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: upstream_base,
            is_default: false,
            block_on_secret: false,
        })
        .unwrap();

    // 1. Activate routerBlockTarget -> must return 403 Blocked by AI Monitor
    let snap = state
        .control_chain_hop(ChainHopAction {
            kind: ChainHopActionKind::RouterBlockTarget,
            target_id: "test-blockable".to_string(),
            app_group_id: None,
            enable: true,
        })
        .unwrap();
    assert!(snap.blocked_targets.contains(&"test-blockable".to_string()));

    let router = build_router(state.clone());
    let req1 = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/test-blockable/v1/chat/completions")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"model":"gpt-4o-mini"}"#))
        .unwrap();
    let resp1 = router.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::FORBIDDEN);

    // 2. Restore (enable: false) -> must return 200 OK
    let snap2 = state
        .control_chain_hop(ChainHopAction {
            kind: ChainHopActionKind::RouterBlockTarget,
            target_id: "test-blockable".to_string(),
            app_group_id: None,
            enable: false,
        })
        .unwrap();
    assert!(!snap2.blocked_targets.contains(&"test-blockable".to_string()));

    let req2 = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/test-blockable/v1/chat/completions")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"model":"gpt-4o-mini"}"#))
        .unwrap();
    let resp2 = router.oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
}

#[test]
fn test_burst_upload_10s_alert_and_one_shot_auto_fuse() {
    let mut tracker = BurstTracker::new();
    assert_eq!(tracker.threshold_mb, 10);
    assert!(!tracker.auto_freeze);

    tracker.set_config(5, true);
    let t0 = Instant::now();

    // 3 MB at t0 -> below 5 MB threshold
    let (sum1, alert1, freeze1) = tracker.record_tx_delta("app:gemini", 3 * 1024 * 1024, t0);
    assert_eq!(sum1, 3 * 1024 * 1024);
    assert!(!alert1);
    assert!(!freeze1);

    // +3 MB at t0+2s -> 6 MB >= 5 MB -> alert=true, one-shot auto_freeze=true
    let (sum2, alert2, freeze2) =
        tracker.record_tx_delta("app:gemini", 3 * 1024 * 1024, t0 + Duration::from_secs(2));
    assert_eq!(sum2, 6 * 1024 * 1024);
    assert!(alert2);
    assert!(freeze2);

    // Next second still above threshold -> alert=true, but auto_freeze=false (one-shot until resumed!)
    let (_, alert3, freeze3) =
        tracker.record_tx_delta("app:gemini", 1024, t0 + Duration::from_secs(3));
    assert!(alert3);
    assert!(!freeze3);

    // After 11s, old samples expire -> rolling sum drops below threshold
    let (sum4, alert4, _) =
        tracker.record_tx_delta("app:gemini", 0, t0 + Duration::from_secs(14));
    assert_eq!(sum4, 0);
    assert!(!alert4);
}

fn collect_rs_files(dir: &Path, acc: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_rs_files(&p, acc);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                acc.push(p);
            }
        }
    }
}
