use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use chrono::Utc;
use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use pulselog::alerts::{
    evaluate_rules_once, format_channel_payload, is_forbidden_ip, sign_hmac_sha256,
    validate_url_syntax, verify_hmac_sha256, AlertNotification,
};
use pulselog::api::{build_router, AppState, AppStateInner};
use pulselog::config::PulseConfig;
use pulselog::db::{AsyncWriterHandle, DbReader};
use pulselog::security::{bootstrap_admin_key, KeyVerifier};

struct TestApp {
    _dir: TempDir,
    router: Router,
    state: AppState,
    admin_key: String,
}

async fn setup_app(mut config: PulseConfig) -> TestApp {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("phase3_test.db");
    config.ip_salt = "phase3-salt".to_string();
    let writer = AsyncWriterHandle::spawn(db_path.clone(), config.clone()).expect("spawn writer");
    let keys = KeyVerifier::new();
    let admin_key = {
        let reader = DbReader::open(&db_path, &config).expect("reader");
        let generated = bootstrap_admin_key(&writer, reader.conn(), None)
            .await
            .expect("bootstrap")
            .expect("generated admin key");
        keys.reload_from_conn(reader.conn()).expect("reload");
        generated
    };
    let state = Arc::new(AppStateInner::new(db_path, config, writer, keys));
    let router = build_router(state.clone());
    TestApp {
        _dir: dir,
        router,
        state,
        admin_key,
    }
}

async fn send_json(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("bytes");
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, parsed)
}

type WebhookLog = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

async fn spawn_mock_webhook() -> (String, WebhookLog) {
    let received: WebhookLog = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/hook",
            post(
                |State(store): State<WebhookLog>, headers: HeaderMap, body: Bytes| async move {
                    let sig = headers
                        .get("x-pulselog-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    store.lock().expect("lock").push((sig, body.to_vec()));
                    StatusCode::OK
                },
            ),
        )
        .with_state(received.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (format!("http://{addr}/hook"), received)
}

#[tokio::test]
async fn test_sse_live_tail_receives_ingested_events_and_filters_by_service() {
    let app = setup_app(PulseConfig::default()).await;
    let mut rx = app.state.live_tx.subscribe();

    let payload = json!({
        "events": [
            { "service": "web", "path": "/health", "status": 200, "latency_ms": 1.0, "msg": "noise" },
            { "service": "billing", "level": "ERROR", "status": 502, "msg": "stripe down" },
            { "service": "auth", "level": "INFO", "msg": "login ok" }
        ]
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(payload.to_string()))
        .expect("req");
    assert_eq!(send_json(&app.router, req).await.0, StatusCode::ACCEPTED);

    let first = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("timeout")
        .expect("event");
    let second = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("timeout")
        .expect("event");
    assert_eq!(first.service, "billing");
    assert_eq!(second.service, "auth");

    let sse_req = Request::builder()
        .uri("/api/v1/logs/stream?service=billing")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("sse req");
    let sse_resp = app.router.clone().oneshot(sse_req).await.expect("oneshot");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let ct = sse_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/event-stream"));
}

#[test]
fn test_ssrf_blocks_private_loopback_and_metadata_ips() {
    for raw in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
    ] {
        let ip = raw.parse().expect("valid ip");
        assert!(is_forbidden_ip(ip), "expected forbidden IP: {raw}");
    }

    assert!(!is_forbidden_ip("8.8.8.8".parse().expect("ip")));
    assert!(validate_url_syntax("http://127.0.0.1:8080/hook", false).is_err());
    assert!(validate_url_syntax("http://localhost/hook", false).is_err());
    assert!(validate_url_syntax("http://169.254.169.254/latest/meta-data", false).is_err());
    assert!(validate_url_syntax("ftp://example.com/hook", false).is_err());
    assert!(validate_url_syntax("https://hooks.example.com/alert", false).is_ok());
}

#[test]
fn test_hmac_sha256_signature_and_constant_time_verify() {
    let secret = "super-secret-hmac-key";
    let payload = br#"{"event":"pulselog.alert"}"#;
    let sig = sign_hmac_sha256(secret, payload);
    assert!(sig.starts_with("sha256="));
    assert!(verify_hmac_sha256(secret, payload, &sig));
    assert!(!verify_hmac_sha256("wrong-secret", payload, &sig));
    assert!(!verify_hmac_sha256(secret, b"tampered", &sig));
    assert!(!verify_hmac_sha256(secret, payload, "invalid"));
}

#[test]
fn test_channel_payload_formatting_telegram_discord_and_webhook() {
    let notif = AlertNotification {
        rule_id: "alt_1".to_string(),
        rule_name: "High 5xx".to_string(),
        service: "checkout".to_string(),
        severity: "CRITICAL".to_string(),
        title: "High 5xx".to_string(),
        summary: "12 errors in 60s".to_string(),
        ts_ms: 1_766_701_200_000,
    };

    let tg_url =
        Url::parse("https://api.telegram.org/bot123/sendMessage?chat_id=-100999").expect("tg");
    let tg = format_channel_payload(&tg_url, &notif);
    assert_eq!(tg["chat_id"], "-100999");
    assert_eq!(tg["parse_mode"], "Markdown");
    assert!(tg["text"].as_str().expect("text").contains("checkout"));

    let dc_url = Url::parse("https://discord.com/api/webhooks/123/abc").expect("dc");
    let dc = format_channel_payload(&dc_url, &notif);
    assert!(dc["embeds"].is_array());
    assert!(dc["content"]
        .as_str()
        .expect("content")
        .contains("CRITICAL"));

    let wh_url = Url::parse("https://hooks.example.com/pulselog").expect("wh");
    let wh = format_channel_payload(&wh_url, &notif);
    assert_eq!(wh["event"], "pulselog.alert");
    assert_eq!(wh["rule_id"], "alt_1");
}

#[tokio::test]
async fn test_alerts_crud_ssrf_rejection_and_live_webhook_delivery() {
    let ssrf_app = setup_app(PulseConfig::default()).await;
    let ssrf_req = Request::builder()
        .method("POST")
        .uri("/api/v1/alerts")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &ssrf_app.admin_key)
        .body(Body::from(
            json!({
                "name": "Bad SSRF",
                "condition_type": "error_count",
                "threshold": 1,
                "webhook_url": "http://127.0.0.1:9999/hook"
            })
            .to_string(),
        ))
        .expect("req");
    assert_eq!(
        send_json(&ssrf_app.router, ssrf_req).await.0,
        StatusCode::BAD_REQUEST
    );

    let (hook_url, received) = spawn_mock_webhook().await;
    let cfg = PulseConfig {
        allow_private_webhooks: true,
        webhook_secret: "test-signing-secret".to_string(),
        ..PulseConfig::default()
    };
    let app = setup_app(cfg).await;

    let create_req = Request::builder()
        .method("POST")
        .uri("/api/v1/alerts")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(
            json!({
                "name": "Test Hook",
                "service": "api",
                "condition_type": "error_count",
                "threshold": 2,
                "webhook_url": hook_url
            })
            .to_string(),
        ))
        .expect("req");
    let (status, created) = send_json(&app.router, create_req).await;
    assert_eq!(status, StatusCode::CREATED);
    let rule_id = created["id"].as_str().expect("id").to_string();

    let test_req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/alerts/{rule_id}/test"))
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let (test_status, test_body) = send_json(&app.router, test_req).await;
    assert_eq!(test_status, StatusCode::OK);
    assert_eq!(test_body["delivered"], true);

    {
        let items = received.lock().expect("lock");
        assert_eq!(items.len(), 1);
        let (sig, body) = &items[0];
        assert!(verify_hmac_sha256("test-signing-secret", body, sig));
    }

    let hist_req = Request::builder()
        .uri("/api/v1/alerts/history")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let (h_status, hist) = send_json(&app.router, hist_req).await;
    assert_eq!(h_status, StatusCode::OK);
    assert_eq!(hist.as_array().expect("array").len(), 1);

    let del_req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/alerts/{rule_id}"))
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    assert_eq!(send_json(&app.router, del_req).await.0, StatusCode::OK);
}

#[tokio::test]
async fn test_alert_evaluator_triggers_and_respects_cooldown() {
    let (hook_url, received) = spawn_mock_webhook().await;
    let cfg = PulseConfig {
        allow_private_webhooks: true,
        webhook_secret: "eval-secret".to_string(),
        ..PulseConfig::default()
    };
    let app = setup_app(cfg).await;
    let now = Utc::now().timestamp_millis();

    let create_req = Request::builder()
        .method("POST")
        .uri("/api/v1/alerts")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(
            json!({
                "name": "Error Spike",
                "service": "pay",
                "condition_type": "error_count",
                "threshold": 2,
                "window_sec": 120,
                "cooldown_sec": 300,
                "webhook_url": hook_url
            })
            .to_string(),
        ))
        .expect("req");
    assert_eq!(
        send_json(&app.router, create_req).await.0,
        StatusCode::CREATED
    );

    let ingest_req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(
            json!({
                "events": [
                    { "ts_ms": now, "service": "pay", "level": "ERROR", "status": 500, "msg": "fail 1" },
                    { "ts_ms": now, "service": "pay", "level": "ERROR", "status": 502, "msg": "fail 2" }
                ]
            })
            .to_string(),
        ))
        .expect("req");
    assert_eq!(
        send_json(&app.router, ingest_req).await.0,
        StatusCode::ACCEPTED
    );
    app.state.writer.flush().await.expect("flush");

    let fired_first = evaluate_rules_once(
        &app.state.db_path,
        &app.state.config,
        &app.state.writer,
        &app.state.http_client,
        now + 1_000,
    )
    .await
    .expect("eval 1");
    assert_eq!(fired_first, 1);

    let fired_cooldown = evaluate_rules_once(
        &app.state.db_path,
        &app.state.config,
        &app.state.writer,
        &app.state.http_client,
        now + 5_000,
    )
    .await
    .expect("eval 2");
    assert_eq!(fired_cooldown, 0);
    assert_eq!(received.lock().expect("lock").len(), 1);
}

#[tokio::test]
async fn test_daily_digest_endpoint() {
    let app = setup_app(PulseConfig::default()).await;
    let now = Utc::now().timestamp_millis();
    let payload = json!({
        "events": [
            { "ts_ms": now, "service": "web", "path": "/health", "status": 200, "latency_ms": 1.0, "msg": "ok" },
            { "ts_ms": now, "service": "web", "level": "ERROR", "status": 500, "latency_ms": 600.0, "msg": "boom" }
        ]
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(payload.to_string()))
        .expect("req");
    assert_eq!(send_json(&app.router, req).await.0, StatusCode::ACCEPTED);
    app.state.writer.flush().await.expect("flush");

    let digest_req = Request::builder()
        .uri("/api/v1/digest")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let (status, digest) = send_json(&app.router, digest_req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(digest["total_events"], 2);
    assert_eq!(digest["noise_events"], 1);
    assert_eq!(digest["open_bugs"], 1);
    assert!(digest["summary_text"]
        .as_str()
        .expect("text")
        .contains("24h Digest"));
}

#[tokio::test]
async fn test_batched_ttl_retention_deletes_old_logs_and_keeps_recent() {
    let app = setup_app(PulseConfig::default()).await;
    let now = Utc::now().timestamp_millis();
    let old_ts = now - (30 * 86_400_000);

    let mut events = Vec::new();
    for i in 0..10 {
        events.push(json!({ "ts_ms": old_ts + i, "service": "api", "level": "INFO", "msg": format!("old-{i}") }));
    }
    for i in 0..5 {
        events.push(json!({ "ts_ms": now + i, "service": "api", "level": "INFO", "msg": format!("new-{i}") }));
    }

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(json!({ "events": events }).to_string()))
        .expect("req");
    assert_eq!(send_json(&app.router, req).await.0, StatusCode::ACCEPTED);
    app.state.writer.flush().await.expect("flush");

    let cutoff = now - (14 * 86_400_000);
    let deleted = app
        .state
        .writer
        .run_retention(cutoff, 4, 10)
        .await
        .expect("retention");
    assert_eq!(deleted, 10);

    let logs_req = Request::builder()
        .uri("/api/v1/logs?limit=50")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let (_, body) = send_json(&app.router, logs_req).await;
    let items = body["items"].as_array().expect("items");
    assert_eq!(items.len(), 5);
}
