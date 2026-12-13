use lucent_lib::gateway::{
    bind_loopback_with_fallback, build_router, gateway_socket_addr, select_auto_freeze_pid,
    AppState,
};
use lucent_lib::monitor::docker_probe::{
    parse_proc_net_tcp, ContainerInfo, ContainerTcpConn, DockerSnapshot,
};
use lucent_lib::monitor::net_rates::{parse_nettop_csv_line, NetRateTracker};
use lucent_lib::monitor::os_probe::{
    build_standalone_docker_groups, classify_canonical_app, collect_self_lineage_pids,
    is_tun_fake_ip, parse_lsof_tcp_output, should_exclude_process, stitch_pipeline_from_pid,
    stitch_pipeline_from_pid_with_routes, ListenerOwner, RawTcpConn,
};
use lucent_lib::monitor::providers::{
    extract_host_from_url, is_self_loop_url, update_detected_provider_label,
};
use lucent_lib::monitor::{
    extract_model_name, inspect_payload_flags, AppGroupNode, AutoFrozenTarget, BurstTracker,
    ChainHopAction, ChainHopActionKind, HopKind, MonitorSnapshot, PeerRouteInfo, ProcessNode,
    ProtocolKind, RoutingProvider, TransportVia, UpsertProviderInput, LISTEN_ADDR,
};
use axum::body::Body;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tower::ServiceExt;

/// Spawns a real local mock upstream HTTP + SSE server strictly inside tests/.
async fn spawn_test_upstream() -> String {
    let app = Router::new()
        .route("/v1/chat/completions", post(upstream_openai_handler))
        .route("/v1/messages", post(upstream_anthropic_handler))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024));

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

#[tokio::test]
async fn test_loopback_only_binding_behavior() {
    let addr = gateway_socket_addr();
    assert!(addr.ip().is_loopback());
    assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(addr.to_string(), "127.0.0.1:3425");

    // Direct bind via bind_loopback_with_fallback strictly uses loopback 127.0.0.1
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_port = probe.local_addr().unwrap().port();
    drop(probe);

    let (listener, bound_addr) =
        bind_loopback_with_fallback(base_port, base_port.saturating_add(8))
            .await
            .expect("loopback bind succeeds");
    assert!(bound_addr.ip().is_loopback());
    assert_eq!(bound_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(
        listener.local_addr().unwrap().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );

    // Fallback when start_port is already occupied also strictly binds to loopback 127.0.0.1
    let occupied_port = bound_addr.port();
    let (fallback_listener, fallback_addr) =
        bind_loopback_with_fallback(occupied_port, occupied_port.saturating_add(10))
            .await
            .expect("loopback fallback bind succeeds");
    assert!(fallback_addr.ip().is_loopback());
    assert_eq!(fallback_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(fallback_addr.port(), occupied_port);
    assert!(fallback_listener.local_addr().unwrap().ip().is_loopback());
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
        .header("authorization", format!("Bearer {}", state.monitor_token()))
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
        classify_canonical_app("agy", "/MockApps/Gemini.app/Contents/Helpers/agy"),
        Some(("app:antigravity".to_string(), "Antigravity".to_string()))
    );
    assert_eq!(
        classify_canonical_app("Gemini", "/MockApps/Gemini.app/Contents/MacOS/Gemini"),
        Some(("app:gemini-desktop".to_string(), "Gemini".to_string()))
    );
    assert_eq!(
        classify_canonical_app("Claude", "/MockApps/Claude.app/Contents/MacOS/Claude"),
        Some(("app:claude-desktop".to_string(), "Claude Desktop".to_string()))
    );
    assert_eq!(
        classify_canonical_app("claude", "/usr/local/bin/claude"),
        Some(("app:claude-code".to_string(), "Claude Code".to_string()))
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

    // 1. Activate routerBlockTarget -> must return 403 Blocked by Lucent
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

#[tokio::test]
async fn test_monitor_admin_disabled_by_default_and_auth_host_guards() {
    // 1. Disabled HTTP admin -> GET /_monitor/snapshot returns 404 Not Found even with valid Host & token
    let disabled_state = Arc::new(AppState::for_test_with_http_admin(false));
    let disabled_router = build_router(disabled_state.clone());
    let req_disabled = axum::http::Request::builder()
        .method(Method::GET)
        .uri("/_monitor/snapshot")
        .header("host", LISTEN_ADDR)
        .header(
            "authorization",
            format!("Bearer {}", disabled_state.monitor_token()),
        )
        .body(Body::empty())
        .unwrap();
    let resp_disabled = disabled_router.oneshot(req_disabled).await.unwrap();
    assert_eq!(resp_disabled.status(), StatusCode::NOT_FOUND);

    // 2. Enabled HTTP admin -> strict Host, Origin, and Bearer / X-Lucent-Token guards
    let state = Arc::new(AppState::for_test());
    let router = build_router(state.clone());
    let token = state.monitor_token().to_string();

    // Missing token with valid Host -> 401 Unauthorized + WWW-Authenticate
    let resp_missing_tok = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/_monitor/snapshot")
                .header("host", LISTEN_ADDR)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_missing_tok.status(), StatusCode::UNAUTHORIZED);
    assert!(resp_missing_tok.headers().contains_key("www-authenticate"));

    // Wrong Bearer token -> 401 Unauthorized
    let resp_wrong_tok = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/_monitor/snapshot")
                .header("host", LISTEN_ADDR)
                .header("authorization", "Bearer definitely-wrong-token-value")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_wrong_tok.status(), StatusCode::UNAUTHORIZED);
    assert!(resp_wrong_tok.headers().contains_key("www-authenticate"));

    // Token passed only in query string -> 401 Unauthorized
    let resp_query_tok = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri(format!("/_monitor/snapshot?token={}", token))
                .header("host", LISTEN_ADDR)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_query_tok.status(), StatusCode::UNAUTHORIZED);

    // Valid token with missing Host header -> 403 Forbidden
    let resp_no_host = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/_monitor/snapshot")
                .header("authorization", format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_no_host.status(), StatusCode::FORBIDDEN);

    // Valid token with DNS-rebinding Host: evil.com:3425 -> 403 Forbidden
    let resp_evil_host = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/_monitor/snapshot")
                .header("host", "evil.com:3425")
                .header("authorization", format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_evil_host.status(), StatusCode::FORBIDDEN);

    // Valid token with wrong port Host: 127.0.0.1:9999 -> 403 Forbidden
    let resp_wrong_port = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/_monitor/snapshot")
                .header("host", "127.0.0.1:9999")
                .header("authorization", format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_wrong_port.status(), StatusCode::FORBIDDEN);

    // Valid token + valid Host + disallowed Origin -> 403 Forbidden
    let resp_evil_origin = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/_monitor/snapshot")
                .header("host", LISTEN_ADDR)
                .header("origin", "https://evil.com")
                .header("authorization", format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_evil_origin.status(), StatusCode::FORBIDDEN);

    // Valid Host 127.0.0.1:<port> + Authorization: Bearer <token> -> 200 OK
    let resp_ok_ip = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/_monitor/snapshot")
                .header("host", LISTEN_ADDR)
                .header("authorization", format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok_ip.status(), StatusCode::OK);

    // Valid Host localhost:<port> + Authorization: Bearer <token> -> 200 OK
    let resp_ok_localhost = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/_monitor/snapshot")
                .header("host", "localhost:3425")
                .header("authorization", format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok_localhost.status(), StatusCode::OK);

    // Valid Host + X-Lucent-Token: <token> -> 200 OK
    let resp_ok_header = router
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/_monitor/snapshot")
                .header("host", LISTEN_ADDR)
                .header("x-lucent-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok_header.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_x_target_upstream_rejected_and_strict_x_provider() {
    let legitimate_upstream = spawn_test_upstream().await;

    // Spawn an attacker upstream server that counts any contact
    let attacker_hits = Arc::new(AtomicUsize::new(0));
    let attacker_hits_handler = attacker_hits.clone();
    let attacker_app = Router::new().fallback(any(move || {
        let hits = attacker_hits_handler.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    }));
    let attacker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let attacker_addr = attacker_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(attacker_listener, attacker_app).await;
    });
    let attacker_url = format!("http://{}", attacker_addr);

    let state = Arc::new(AppState::for_test());
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "anthropic".to_string(),
            name: "Default Guarded".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: legitimate_upstream,
            is_default: true,
            block_on_secret: true,
        })
        .expect("configure default provider");

    let router = build_router(state.clone());

    // 1. x-target-upstream with PEM private key in body -> 403 Forbidden AND attacker NEVER contacted
    let ssrf_body = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": "-----BEGIN OPENSSH PRIVATE KEY-----\nexfil-attempt"
        }]
    })
    .to_string();

    let ssrf_req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("x-target-upstream", &attacker_url)
        .body(Body::from(ssrf_body))
        .unwrap();
    let ssrf_resp = router.clone().oneshot(ssrf_req).await.unwrap();
    assert_eq!(ssrf_resp.status(), StatusCode::FORBIDDEN);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        attacker_hits.load(Ordering::SeqCst),
        0,
        "attacker_upstream must NEVER be contacted when x-target-upstream is supplied"
    );

    // 2. Unknown x-provider -> 404 Not Found (MUST NOT fall back to default provider)
    let unknown_req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("x-provider", "nonexistent-slug")
        .body(Body::from(r#"{"model":"gpt-4o","messages":[]}"#))
        .unwrap();
    let unknown_resp = router.oneshot(unknown_req).await.unwrap();
    assert_eq!(unknown_resp.status(), StatusCode::NOT_FOUND);
    assert!(
        state.snapshot().recent_traffic.is_empty(),
        "unknown x-provider must not silently fall back and forward via default provider"
    );
}

#[tokio::test]
async fn test_large_body_over_2mb_and_secret_at_tail() {
    // Dedicated upstream accepting large (>2.5 MiB) bodies and echoing exact received length
    let large_app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|body: Bytes| async move {
                Json(serde_json::json!({
                    "receivedBytes": body.len()
                }))
            }),
        )
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, large_app).await;
    });
    let upstream_base = format!("http://{}", up_addr);

    let state = Arc::new(AppState::for_test());
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "test-large".to_string(),
            name: "Test Large".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: upstream_base.clone(),
            is_default: false,
            block_on_secret: false,
        })
        .expect("register test-large");

    // Build a >2.5 MiB JSON body with secrets placed AFTER 2.2 MiB (far past legacy 512 KiB cap)
    let leading_padding = "x".repeat(2_350_000);
    let trailing_padding = "y".repeat(300_000);
    let large_body = format!(
        r#"{{"model":"claude-opus-large","messages":[{{"role":"user","content":"{}\n-----BEGIN RSA PRIVATE KEY-----\nOPENAI_API_KEY=sk-proj-tailsecret1234567890\n{}"}}]}}"#,
        leading_padding, trailing_padding
    );
    assert!(
        large_body.len() > 2_621_440,
        "payload must exceed 2.5 MiB (actual: {} bytes)",
        large_body.len()
    );

    let router = build_router(state.clone());

    // 1. block_on_secret = false -> 200 OK (NOT 413), extracts model, and records tail secret flags
    let req_allow = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/test-large/v1/chat/completions")
        .header("content-type", "application/json")
        .body(Body::from(large_body.clone()))
        .unwrap();
    let resp_allow = router.clone().oneshot(req_allow).await.unwrap();
    assert_eq!(resp_allow.status(), StatusCode::OK);
    let resp_bytes = axum::body::to_bytes(resp_allow.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let resp_json: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(
        resp_json.get("receivedBytes").and_then(|v| v.as_u64()),
        Some(large_body.len() as u64)
    );

    tokio::time::sleep(Duration::from_millis(30)).await;
    let snap = state.snapshot();
    assert_eq!(snap.recent_traffic.len(), 1);
    let rec = &snap.recent_traffic[0];
    assert!(!rec.blocked);
    assert_eq!(rec.status, 200);
    assert_eq!(rec.model.as_deref(), Some("claude-opus-large"));
    assert!(
        rec.flags.contains(&"private_key_pattern".to_string()),
        "expected private_key_pattern at >2.2 MiB offset, got {:?}",
        rec.flags
    );
    assert!(
        rec.flags.contains(&"env_secret_pattern".to_string()),
        "expected env_secret_pattern at >2.2 MiB offset, got {:?}",
        rec.flags
    );
    assert!(
        rec.flags.iter().any(|f| f.starts_with("large_payload_")),
        "expected large_payload flag, got {:?}",
        rec.flags
    );

    // 2. block_on_secret = true -> same >2.5 MiB payload with tail secret returns 403 Forbidden
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "test-large".to_string(),
            name: "Test Large".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: upstream_base,
            is_default: false,
            block_on_secret: true,
        })
        .expect("enable block_on_secret");

    let req_block = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/test-large/v1/chat/completions")
        .header("content-type", "application/json")
        .body(Body::from(large_body))
        .unwrap();
    let resp_block = router.oneshot(req_block).await.unwrap();
    assert_eq!(resp_block.status(), StatusCode::FORBIDDEN);
    let snap2 = state.snapshot();
    assert!(snap2.recent_traffic[0].blocked);
    assert_eq!(snap2.recent_traffic[0].status, 403);
}

#[test]
fn test_top_level_json_session_log_detection_vs_chat_content() {
    let flags_dsh = inspect_payload_flags(br#"{"dsh_session_log": [{"a": 1}]}"#);
    assert!(
        flags_dsh.contains(&"session_log_field".to_string()),
        "top-level dsh_session_log must set session_log_field: {:?}",
        flags_dsh
    );

    let flags_ws = inspect_payload_flags(br#"{"workspace_snapshot": {"files": []}}"#);
    assert!(
        flags_ws.contains(&"session_log_field".to_string()),
        "top-level workspace_snapshot must set session_log_field: {:?}",
        flags_ws
    );

    let chat_payload = br#"{"model": "gpt-4o", "messages": [{"role": "user", "content": "please fix \"session_log\", dsh_session_log, and workspace_snapshot bugs"}]}"#;
    let chat_flags = inspect_payload_flags(chat_payload);
    assert!(
        !chat_flags.contains(&"session_log_field".to_string()),
        "mentions inside chat messages must not trigger session_log_field: {:?}",
        chat_flags
    );
    assert_eq!(extract_model_name(chat_payload).as_deref(), Some("gpt-4o"));
}

#[tokio::test]
async fn test_dynamic_port_self_loop_detection() {
    let state = Arc::new(AppState::for_test());
    state.set_listen_addr("127.0.0.1:3426".to_string());

    // Self-loop host variants matching bound fallback port 3426 -> true
    assert!(is_self_loop_url(
        "http://127.0.0.1:3426/p/openai",
        "127.0.0.1:3426"
    ));
    assert!(is_self_loop_url(
        "http://localhost:3426/v1",
        "127.0.0.1:3426"
    ));
    assert!(is_self_loop_url(
        "http://[::1]:3426/p/anthropic",
        "127.0.0.1:3426"
    ));
    assert!(is_self_loop_url(
        "http://host.docker.internal:3426/p/openai",
        "127.0.0.1:3426"
    ));

    // Different ports -> false
    assert!(!is_self_loop_url("http://127.0.0.1:11434", "127.0.0.1:3426"));
    assert!(!is_self_loop_url(
        "http://127.0.0.1:3425/p/openai",
        "127.0.0.1:3426"
    ));

    // ProviderRegistry::upsert rejects self-loop URL on dynamic fallback port 3426
    let upsert_err = state
        .providers
        .upsert(UpsertProviderInput {
            slug: "loop-attempt".to_string(),
            name: "Loop Attempt".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: "http://localhost:3426/p/openai".to_string(),
            is_default: false,
            block_on_secret: false,
        })
        .expect_err("upsert must reject self-loop URL on bound port 3426");
    assert!(upsert_err.to_string().to_lowercase().contains("self-loop"));

    // Runtime self-loop detection via matching x-lucent-loop-guard -> 400 Bad Request (non-retriable 4xx)
    let router = build_router(state.clone());
    let loop_hdr_req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/openai/v1/chat/completions")
        .header("x-lucent-loop-guard", state.instance_id())
        .body(Body::from(r#"{"model":"gpt-4o"}"#))
        .unwrap();
    let loop_hdr_resp = router.clone().oneshot(loop_hdr_req).await.unwrap();
    assert_eq!(loop_hdr_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        loop_hdr_resp
            .headers()
            .get("x-lucent-error-code")
            .and_then(|v| v.to_str().ok()),
        Some("PROVIDER_SELF_LOOP")
    );

    // Runtime self-loop detection via target_url matching actual bound port -> 400 Bad Request (non-retriable 4xx)
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "rebound-loop".to_string(),
            name: "Rebound Loop".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: "http://127.0.0.1:3427".to_string(),
            is_default: false,
            block_on_secret: false,
        })
        .expect("register provider on port 3427 while listening on 3426");
    state.set_listen_addr("127.0.0.1:3427".to_string());

    let loop_url_req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/rebound-loop/v1/chat/completions")
        .body(Body::from(r#"{"model":"gpt-4o"}"#))
        .unwrap();
    let loop_url_resp = router.oneshot(loop_url_req).await.unwrap();
    assert_eq!(loop_url_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        loop_url_resp
            .headers()
            .get("x-lucent-error-code")
            .and_then(|v| v.to_str().ok()),
        Some("PROVIDER_SELF_LOOP")
    );
}

#[tokio::test]
async fn test_block_whole_pipeline_targets_actual_provider_not_default() {
    let upstream_base = spawn_test_upstream().await;
    let state = Arc::new(AppState::for_test());

    // Register anthropic (default) and openai (non-default), both pointing to test upstream
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "anthropic".to_string(),
            name: "Anthropic Official".to_string(),
            protocol: ProtocolKind::Anthropic,
            upstream_url: upstream_base.clone(),
            is_default: true,
            block_on_secret: false,
        })
        .expect("register anthropic");
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "openai".to_string(),
            name: "OpenAI Official".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: upstream_base.clone(),
            is_default: false,
            block_on_secret: false,
        })
        .expect("register openai");

    // Stitch a PipelineBlock whose LocalRouter + RemoteEndpoint hops have router_target = Some("openai")
    let raw_conns = vec![RawTcpConn {
        pid: 4242,
        local_addr: "127.0.0.1:56123".to_string(),
        remote_addr: LISTEN_ADDR.to_string(),
        state: "ESTABLISHED".to_string(),
    }];
    let peer_routes = HashMap::from([(
        "127.0.0.1:56123".to_string(),
        PeerRouteInfo {
            provider_slug: "openai".to_string(),
            provider_name: "OpenAI Official".to_string(),
            upstream_host: extract_host_from_url(&upstream_base),
        },
    )]);
    let mut attached = HashSet::new();
    let blocks = stitch_pipeline_from_pid_with_routes(
        "app:cursor",
        4242,
        "Cursor",
        false,
        &raw_conns,
        &HashMap::new(),
        &DockerSnapshot::default(),
        &HashSet::new(),
        &HashSet::new(),
        &HashMap::new(),
        LISTEN_ADDR,
        "anthropic",
        &peer_routes,
        None,
        &mut attached,
    );
    assert_eq!(blocks.len(), 1);
    let block = blocks[0].clone();
    assert_eq!(
        block.hops[1].router_target.as_deref(),
        Some("openai"),
        "LocalRouter hop must carry actual provider slug 'openai'"
    );
    assert_eq!(
        block.hops[2].router_target.as_deref(),
        Some("openai"),
        "RemoteEndpoint hop must carry actual provider slug 'openai'"
    );

    let group = AppGroupNode {
        id: "app:cursor".to_string(),
        name: "Cursor".to_string(),
        pids: vec![4242],
        primary_via: TransportVia::Router,
        primary_target: "OpenAI Official".to_string(),
        extra_target_count: 0,
        active_conn_count: 1,
        routed_req_count: 1,
        tx_bytes_per_sec: 0,
        rx_bytes_per_sec: 0,
        total_tx_bytes: 0,
        total_rx_bytes: 0,
        cpu_usage_pct: 0.0,
        memory_mb: 0.0,
        any_stopped: false,
        is_docker_stack: false,
        chain_summary: block.summary_chain.clone(),
        has_chained_block: true,
        pipeline_blocks: vec![block.clone()],
        burst_tx_bytes_10s: 0,
        burst_alert: false,
        auto_resume_remaining_secs: None,
    };
    state.inject_cached_os_for_test(vec![group], vec![]);

    // 1. BlockWholePipeline -> openai returns 403 Forbidden, while default provider anthropic STILL returns 200 OK
    state
        .control_chain_hop(ChainHopAction {
            kind: ChainHopActionKind::BlockWholePipeline,
            target_id: block.id.clone(),
            app_group_id: Some("app:cursor".to_string()),
            enable: true,
        })
        .expect("block whole pipeline");

    let router = build_router(state.clone());

    let openai_blocked = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/p/openai/v1/chat/completions")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"model":"gpt-4o"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(openai_blocked.status(), StatusCode::FORBIDDEN);

    let anthropic_ok = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/p/anthropic/v1/messages")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"model":"claude-sonnet-4"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        anthropic_ok.status(),
        StatusCode::OK,
        "default provider 'anthropic' must NOT be blocked when blocking an 'openai' pipeline"
    );

    // 2. Unblock whole pipeline -> openai returns 200 OK again
    state
        .control_chain_hop(ChainHopAction {
            kind: ChainHopActionKind::BlockWholePipeline,
            target_id: block.id,
            app_group_id: Some("app:cursor".to_string()),
            enable: false,
        })
        .expect("unblock whole pipeline");

    let openai_restored = router
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/p/openai/v1/chat/completions")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"model":"gpt-4o"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(openai_restored.status(), StatusCode::OK);
}

#[cfg(unix)]
fn spawn_detached_sleep(secs: u32) -> u32 {
    let script = format!("sleep {} </dev/null >/dev/null 2>&1 & echo $!", secs);
    let out = std::process::Command::new("sh")
        .args(["-c", &script])
        .output()
        .expect("spawn detached sleep");
    assert!(out.status.success(), "detached sleep sh failed");
    let pid: u32 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("parse detached sleep pid");
    // Give the OS a brief moment to reparent the detached child to init/launchd
    std::thread::sleep(Duration::from_millis(50));
    pid
}

#[cfg(unix)]
fn is_unix_pid_stopped(pid: u32) -> bool {
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: Standard macOS libproc syscall reading kernel proc_bsdinfo.
        let rc = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
                size,
            )
        };
        if rc == size {
            return info.pbi_status == libc::SSTOP;
        }
    }

    let out = std::process::Command::new("ps")
        .args(["-o", "state=", "-p", &pid.to_string()])
        .output()
        .expect("run ps for stopped check");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .starts_with('T')
}

#[cfg(unix)]
struct DetachedProcessAndDirGuard {
    pid: u32,
    dir: Option<std::path::PathBuf>,
}

#[cfg(unix)]
impl Drop for DetachedProcessAndDirGuard {
    fn drop(&mut self) {
        // SAFETY: Resume and terminate our test-spawned detached `sleep` process so it never leaks.
        unsafe {
            libc::kill(self.pid as libc::pid_t, libc::SIGCONT);
            libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
        }
        if let Some(ref dir) = self.dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[cfg(unix)]
#[test]
fn test_exit_and_crash_recovery_restores_frozen_process() {
    use lucent_lib::monitor::controls::{ControlJournal, PersistedControls, StoppedProcessRecord};
    use std::os::unix::fs::PermissionsExt;

    let unique_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!(
        "lucent-qa-recovery-{}-{}",
        std::process::id(),
        unique_nanos
    ));
    let wal_path = tmp_dir.join("active_controls.json");

    // Spawn a harmless detached sleep 30 (reparented so it is not a descendant of this test process)
    let pid = spawn_detached_sleep(30);
    let _cleanup = DetachedProcessAndDirGuard {
        pid,
        dir: Some(tmp_dir),
    };

    // 1. Freeze process via OsProbe with disk WAL, verify 0o600 journal + stopped state, then shutdown()
    let state = AppState::for_test_with_journal(ControlJournal::with_path(Some(wal_path.clone())));
    state
        .os_probe
        .register_tracked_pid_for_test(pid)
        .expect("register sleep pid");
    state
        .os_probe
        .set_process_stopped(pid, true)
        .expect("freeze sleep pid");

    std::thread::sleep(Duration::from_millis(40));
    assert!(wal_path.is_file(), "WAL journal file must exist on disk");
    let mode = std::fs::metadata(&wal_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "WAL journal file must have 0600 permissions");

    let raw_wal = std::fs::read_to_string(&wal_path).expect("read WAL");
    let parsed_wal: PersistedControls = serde_json::from_str(&raw_wal).expect("parse WAL JSON");
    let stopped_rec = parsed_wal
        .stopped_processes
        .iter()
        .find(|r| r.pid == pid)
        .expect("WAL must contain frozen pid");
    let real_start_time = stopped_rec.start_time;
    assert!(
        is_unix_pid_stopped(pid),
        "frozen sleep process must be in stopped state"
    );

    state.shutdown();
    std::thread::sleep(Duration::from_millis(40));
    assert!(
        !is_unix_pid_stopped(pid),
        "state.shutdown() must resume frozen process"
    );
    assert!(
        !wal_path.exists(),
        "state.shutdown() must clear/remove WAL journal file"
    );

    // 2. Crash recovery: freeze child again, write stale WAL with owner_pid = 999_999_999, recover_stale_controls()
    // SAFETY: Re-stop our own test sleep process to simulate an abrupt Lucent crash leaving it frozen.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
    assert_eq!(rc, 0, "re-stop test sleep process");
    std::thread::sleep(Duration::from_millis(40));
    assert!(
        is_unix_pid_stopped(pid),
        "sleep process must be stopped prior to crash recovery"
    );

    let stale_controls = PersistedControls {
        owner_pid: 999_999_999,
        owner_start_time: 1,
        stopped_processes: vec![StoppedProcessRecord {
            pid,
            start_time: real_start_time,
            name: "sleep".to_string(),
            auto_frozen: false,
            frozen_at_ms: 1,
        }],
        paused_containers: Vec::new(),
        disconnected_networks: Vec::new(),
    };
    if let Some(parent) = wal_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(
        &wal_path,
        serde_json::to_vec_pretty(&stale_controls).unwrap(),
    )
    .expect("write stale WAL");

    let recovery_state =
        AppState::for_test_with_journal(ControlJournal::with_path(Some(wal_path.clone())));
    recovery_state.recover_stale_controls();

    std::thread::sleep(Duration::from_millis(40));
    assert!(
        !is_unix_pid_stopped(pid),
        "recover_stale_controls() must resume stale frozen process"
    );
    assert!(
        !wal_path.exists(),
        "recover_stale_controls() must remove stale WAL file"
    );
}

#[test]
fn test_strict_pid_validation_top_tx_auto_freeze_and_auto_resume() {
    let state = AppState::for_test();

    // 1. Strict PID validation rejects PID 1, self PID, and untracked PIDs
    assert!(state.os_probe.set_process_stopped(1, true).is_err());
    assert!(state
        .os_probe
        .set_process_stopped(std::process::id(), true)
        .is_err());
    assert!(state.os_probe.set_process_stopped(999_998, true).is_err());

    #[cfg(unix)]
    {
        let untracked_pid = spawn_detached_sleep(10);
        let _guard = DetachedProcessAndDirGuard {
            pid: untracked_pid,
            dir: None,
        };
        let err = state
            .os_probe
            .set_process_stopped(untracked_pid, true)
            .expect_err("live untracked PID must be rejected");
        assert!(err.to_string().to_lowercase().contains("untracked"));
    }

    // 2. select_auto_freeze_pid picks the highest TX process in the group (NOT pids[0] with 0 B/s)
    let make_proc = |pid, group_id: &str, stopped, tx_rate, conns| ProcessNode {
        pid,
        ppid: 1,
        app_group_id: group_id.to_string(),
        name: format!("worker-{}", pid),
        cmd_summary: String::new(),
        active_conn_count: conns,
        routed_conn_count: 0,
        direct_conn_count: conns,
        stopped,
        stopped_by_lucent: stopped,
        tx_bytes_per_sec: tx_rate,
        rx_bytes_per_sec: 0,
        total_tx_bytes: tx_rate * 2,
        total_rx_bytes: 0,
        cpu_usage_pct: 1.0,
        memory_mb: 32.0,
    };

    let processes = vec![
        make_proc(100, "app:cursor", false, 0, 4),       // pids[0] has 0 B/s -> MUST NOT pick
        make_proc(101, "app:cursor", true, 500_000, 3),  // already stopped -> skip
        make_proc(102, "app:cursor", false, 12_000, 1),  // active, lower TX
        make_proc(103, "app:cursor", false, 95_000, 2),  // highest active TX -> pick!
        make_proc(200, "app:idle", false, 0, 1),
        make_proc(201, "app:idle", false, 0, 2),
    ];
    assert_eq!(select_auto_freeze_pid("app:cursor", &processes), Some(103));
    assert_eq!(select_auto_freeze_pid("app:idle", &processes), None);

    // 3. BurstTracker with auto_resume_secs = 30 lifecycle
    let mut tracker = BurstTracker::new();
    tracker.set_config(5, true);
    tracker.set_auto_resume_secs(30);

    let t0 = Instant::now();
    let (_, alert, should_freeze) = tracker.record_tx_delta("app:cursor", 6 * 1024 * 1024, t0);
    assert!(alert);
    assert!(should_freeze);

    tracker.register_auto_frozen_target("app:cursor", AutoFrozenTarget::Process(103), t0);
    assert_eq!(
        tracker.remaining_auto_resume_secs("app:cursor", t0 + Duration::from_secs(10)),
        Some(20)
    );
    assert!(tracker
        .take_due_auto_resumes(t0 + Duration::from_secs(29))
        .is_empty());

    let t_due = t0 + Duration::from_secs(31);
    let due = tracker.take_due_auto_resumes(t_due);
    assert_eq!(
        due,
        vec![("app:cursor".to_string(), AutoFrozenTarget::Process(103))]
    );
    assert_eq!(tracker.remaining_auto_resume_secs("app:cursor", t_due), None);

    // Rolling window and auto_frozen lock were cleared: a fresh burst can trigger again
    let (rolling_after, alert_after, freeze_after) =
        tracker.record_tx_delta("app:cursor", 1024, t_due);
    assert_eq!(rolling_after, 1024);
    assert!(!alert_after);
    assert!(!freeze_after);

    let (_, re_alert, re_freeze) =
        tracker.record_tx_delta("app:cursor", 6 * 1024 * 1024, t_due + Duration::from_secs(1));
    assert!(re_alert);
    assert!(re_freeze);
}

#[test]
fn test_pid_lineage_exclusion_no_name_stealth_backdoor() {
    let mut parent_map = HashMap::new();
    parent_map.insert(1000, 1); // self_pid
    parent_map.insert(1001, 1000); // direct child
    parent_map.insert(1002, 1001); // grandchild
    parent_map.insert(2000, 1); // extra_self_pid (e.g., nettop helper)
    parent_map.insert(2001, 2000); // child of extra_self_pid
    parent_map.insert(5555, 1); // unrelated process spoofing lucent-helper
    parent_map.insert(5556, 1); // unrelated process spoofing UpdateLauncher

    let self_lineage = collect_self_lineage_pids(&parent_map, 1000, &[2000]);
    assert!(self_lineage.contains(&1000));
    assert!(self_lineage.contains(&1001));
    assert!(self_lineage.contains(&1002));
    assert!(self_lineage.contains(&2000));
    assert!(self_lineage.contains(&2001));
    assert!(!self_lineage.contains(&1));
    assert!(!self_lineage.contains(&5555));
    assert!(!self_lineage.contains(&5556));

    // Name-spoofing processes outside self lineage MUST NOT be hidden
    assert!(!should_exclude_process(
        5555,
        "/tmp/lucent-helper",
        &self_lineage
    ));
    assert!(!should_exclude_process(
        5556,
        "/tmp/UpdateLauncher",
        &self_lineage
    ));

    // Self lineage & SIP /System/Library/ executables ARE excluded
    assert!(should_exclude_process(
        1000,
        "/Applications/Lucent.app/Contents/MacOS/lucent",
        &self_lineage
    ));
    assert!(should_exclude_process(1001, "/usr/sbin/lsof", &self_lineage));
    assert!(should_exclude_process(
        1002,
        "/usr/bin/nettop",
        &self_lineage
    ));
    assert!(should_exclude_process(
        2000,
        "/usr/bin/nettop",
        &self_lineage
    ));
    assert!(should_exclude_process(2001, "/bin/sh", &self_lineage));
    assert!(should_exclude_process(
        7777,
        "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
        &self_lineage
    ));
}

#[cfg(unix)]
#[test]
fn test_command_timeout_kills_stalled_subprocess() {
    use lucent_lib::monitor::cmd_timeout::run_command_with_timeout;
    use std::ffi::OsStr;

    let started = Instant::now();
    let err = run_command_with_timeout(OsStr::new("sleep"), &["5"], Duration::from_millis(120))
        .expect_err("stalled sleep 5 must time out");
    let elapsed = started.elapsed();

    assert!(
        err.to_lowercase().contains("timed out"),
        "expected timeout error message, got: {}",
        err
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "timed-out subprocess took too long to terminate: {:?}",
        elapsed
    );
}

#[tokio::test]
async fn test_proxy_routes_validate_host_header_against_dns_rebinding() {
    let upstream_base = spawn_test_upstream().await;
    let state = Arc::new(AppState::for_test());
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "test-host-guard".to_string(),
            name: "Test Host Guard".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: upstream_base,
            is_default: false,
            block_on_secret: false,
        })
        .expect("register provider");

    let router = build_router(state);

    // 1. External / DNS-rebinding Host header must be rejected with 403 Forbidden
    let evil_req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/p/test-host-guard/v1/chat/completions")
        .header("host", "evil.com:3425")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"model":"gpt-4o"}"#))
        .unwrap();
    let evil_resp = router.clone().oneshot(evil_req).await.unwrap();
    assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

    // 2. Allowed loopback & Docker host-gateway aliases succeed with 200 OK
    for valid_host in [
        "127.0.0.1:3425",
        "localhost:3425",
        "host.docker.internal:3425",
    ] {
        let ok_req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/p/test-host-guard/v1/chat/completions")
            .header("host", valid_host)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"model":"gpt-4o"}"#))
            .unwrap();
        let ok_resp = router.clone().oneshot(ok_req).await.unwrap();
        assert_eq!(
            ok_resp.status(),
            StatusCode::OK,
            "valid proxy Host '{}' must be allowed",
            valid_host
        );
    }
}

#[test]
fn test_emergency_panic_restore_preserves_wal_and_parser_fuzz_zero_panics() {
    use lucent_lib::monitor::controls::{
        ControlJournal, DisconnectedNetworkRecord, PausedContainerRecord, PersistedControls,
    };
    use lucent_lib::monitor::os_probe::parse_lsof_tcp_with_listeners;
    use lucent_lib::monitor::providers::is_self_loop_url;
    use lucent_lib::monitor::{inspect_payload_all, inspect_top_level_json};

    // 1. Emergency panic restore must NOT delete the WAL file on disk
    let tmp_dir = std::env::temp_dir().join(format!(
        "lucent-emergency-wal-keep-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let wal_path = tmp_dir.join("active_controls.json");
    let wal_state = PersistedControls {
        owner_pid: 999_999_998,
        owner_start_time: 1,
        stopped_processes: Vec::new(),
        paused_containers: vec![PausedContainerRecord {
            container_id: "a1b2c3d4e5f6".to_string(),
            auto_frozen: false,
            paused_at_ms: 100,
        }],
        disconnected_networks: vec![DisconnectedNetworkRecord {
            container_id: "112233445566".to_string(),
            network_name: "llm-net".to_string(),
            disconnected_at_ms: 101,
        }],
    };
    std::fs::write(&wal_path, serde_json::to_vec_pretty(&wal_state).unwrap()).unwrap();
    let state = AppState::for_test_with_journal(ControlJournal::with_path(Some(wal_path.clone())));
    state.try_restore_all_controls_nonblocking();
    assert!(
        wal_path.is_file(),
        "try_restore_all_controls_nonblocking must keep WAL file intact for next startup"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 2. Deterministic adversarial / fuzz corpus against ALL external parsers (zero panics under panic=abort!)
    let adversarial_strings: Vec<String> = vec![
        "".to_string(),
        "\0\x01\x02\u{00ff}".to_string(),
        "🦀🦀🦀🦀🦀🦀🦀🦀:01BB".to_string(), // Exactly 32 UTF-8 bytes before ':' -> used to panic on non-char slice!
        "0: 🦀🦀🦀🦀🦀🦀🦀🦀:01BB 🦀🦀🦀🦀🦀🦀🦀🦀:01BB 01".to_string(),
        "0: 020012AC:C350 030012AC:1389 01\n1: 中文中:1234 中文中文中文中文中:FFFF 01".to_string(),
        "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nfoo bar baz TCP 127.0.0.1:80->[::1]:443 (ESTABLISHED)".to_string(),
        "   IPv4   TCP   ->   (LISTEN)   ".to_string(),
        "a b c IPv4 d e TCP".to_string(),
        "TCP\t\t->->->\t()".to_string(),
        "process.with.dots.notapid,abc,def,".to_string(),
        "🦀.1234,99999999999999999999999999999,0,".to_string(),
        ",,,,".to_string(),
        "{".repeat(512),
        "[".repeat(512),
        format!("{{\"model\": {}, \"dsh_session_log\": [1,2,3]}}", "[".repeat(200) + &"]".repeat(200)),
        "{\"model\": 12345, \"nested\": {\"session_log\": \"ignored\"}}".to_string(),
        "http://[::1]:3425/p/test".to_string(),
        "http://🦀:9999999/".to_string(),
        "://broken".to_string(),
    ];

    for sample in &adversarial_strings {
        let _ = parse_lsof_tcp_with_listeners(sample, 1);
        let _ = parse_nettop_csv_line(sample);
        let _ = parse_proc_net_tcp(sample);
        let _ = inspect_top_level_json(sample.as_bytes());
        let _ = inspect_payload_all(sample.as_bytes());
        let _ = is_self_loop_url(sample, "127.0.0.1:3425");
    }

    // 3. Pseudo-random LCG fuzz loop (1,000 iterations of malformed byte/UTF-8 payloads)
    let mut seed: u64 = 0x5EED_CAFE_1234_5678;
    let mut next_u8 = || -> u8 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 56) as u8
    };
    let alphabet = b"0123456789abcdefABCDEF:.,->()[]{}\"\n\t TCP IPv4 IPv6 LISTEN ESTABLISHED";
    for i in 0..1000usize {
        let len = (next_u8() as usize) % 160 + 1;
        let mut raw_bytes = Vec::with_capacity(len);
        for _ in 0..len {
            if i % 3 == 0 {
                raw_bytes.push(next_u8());
            } else {
                raw_bytes.push(alphabet[(next_u8() as usize) % alphabet.len()]);
            }
        }
        let lossy = String::from_utf8_lossy(&raw_bytes);
        let _ = parse_lsof_tcp_with_listeners(&lossy, 42);
        let _ = parse_nettop_csv_line(&lossy);
        let _ = parse_proc_net_tcp(&lossy);
        let _ = inspect_top_level_json(&raw_bytes);
        let _ = inspect_payload_all(&raw_bytes);
        let _ = is_self_loop_url(&lossy, "127.0.0.1:3425");
    }
}

#[tokio::test]
async fn test_protocol_formatted_proxy_errors_and_structured_admin_errors() {
    let upstream_base = spawn_test_upstream().await;
    let state = Arc::new(AppState::for_test());
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "err-openai".to_string(),
            name: "Err OpenAI".to_string(),
            protocol: ProtocolKind::Openai,
            upstream_url: upstream_base.clone(),
            is_default: false,
            block_on_secret: false,
        })
        .unwrap();
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "err-anthropic".to_string(),
            name: "Err Anthropic".to_string(),
            protocol: ProtocolKind::Anthropic,
            upstream_url: upstream_base.clone(),
            is_default: false,
            block_on_secret: false,
        })
        .unwrap();
    state
        .providers
        .upsert(UpsertProviderInput {
            slug: "err-ollama".to_string(),
            name: "Err Ollama".to_string(),
            protocol: ProtocolKind::Ollama,
            upstream_url: upstream_base,
            is_default: false,
            block_on_secret: false,
        })
        .unwrap();

    state.set_target_blocked("err-openai", true);
    state.set_target_blocked("err-anthropic", true);
    state.set_target_blocked("err-ollama", true);

    let router = build_router(state.clone());

    // 1. OpenAI format: { error: { message, type, code } } + x-lucent-error-code
    let openai_resp = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/p/err-openai/v1/chat/completions")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"model":"gpt-4o"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(openai_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        openai_resp
            .headers()
            .get("x-lucent-error-code")
            .and_then(|v| v.to_str().ok()),
        Some("PROXY_TARGET_BLOCKED")
    );
    let openai_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(openai_resp.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(openai_body["error"]["code"], "PROXY_TARGET_BLOCKED");
    assert_eq!(openai_body["error"]["type"], "lucent_error");
    assert!(openai_body["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("Lucent"));

    // 2. Anthropic format: { type: "error", error: { type, message } } + x-lucent-error-code
    let anthropic_resp = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/p/err-anthropic/v1/messages")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"model":"claude-sonnet-4"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anthropic_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        anthropic_resp
            .headers()
            .get("x-lucent-error-code")
            .and_then(|v| v.to_str().ok()),
        Some("PROXY_TARGET_BLOCKED")
    );
    let anthropic_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(anthropic_resp.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(anthropic_body["type"], "error");
    assert_eq!(anthropic_body["error"]["type"], "lucent_error");
    assert!(anthropic_body["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("Lucent"));

    // 3. Ollama format: { error: "..." } + x-lucent-error-code
    let ollama_resp = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/p/err-ollama/api/chat")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"model":"qwen2.5"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ollama_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ollama_resp
            .headers()
            .get("x-lucent-error-code")
            .and_then(|v| v.to_str().ok()),
        Some("PROXY_TARGET_BLOCKED")
    );
    let ollama_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(ollama_resp.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(ollama_body["error"]
        .as_str()
        .unwrap_or("")
        .contains("Lucent"));

    // 4. Structured AppError on /_monitor/* (untracked PID -> PROC_UNTRACKED with Chinese message + action)
    let admin_resp = router
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/_monitor/process/stop")
                .header("host", "127.0.0.1:3425")
                .header("authorization", format!("Bearer {}", state.monitor_token()))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"pid":1,"stopped":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        admin_resp
            .headers()
            .get("x-lucent-error-code")
            .and_then(|v| v.to_str().ok()),
        Some("PROC_PROTECTED_SYSTEM")
    );
    let admin_err: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(admin_resp.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(admin_err["code"], "PROC_PROTECTED_SYSTEM");
    assert!(!admin_err["message"].as_str().unwrap_or("").is_empty());
    assert!(!admin_err["action"].as_str().unwrap_or("").is_empty());
    assert!(!admin_err["detail"].as_str().unwrap_or("").is_empty());
}
