use std::io::{Cursor, Read, Write};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use chrono::Utc;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use tower::ServiceExt;
use zip::ZipArchive;

use pulselog::api::{build_router, AppState, AppStateInner};
use pulselog::config::PulseConfig;
use pulselog::db::{AsyncWriterHandle, DbReader};
use pulselog::security::{
    bootstrap_admin_key, BoundedRateLimiter, KeyVerifier, MAX_RATE_LIMIT_KEYS,
};

struct TestApp {
    _dir: TempDir,
    router: Router,
    state: AppState,
    admin_key: String,
}

async fn setup_app(mut config: PulseConfig) -> TestApp {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("http_test.db");
    config.ip_salt = "http-test-salt".to_string();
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
    let body = to_bytes(resp.into_body(), 10 * 1024 * 1024)
        .await
        .expect("body bytes");
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, parsed)
}

async fn create_scoped_key(app: &TestApp, name: &str, scope: &str) -> (String, String) {
    let payload = json!({ "name": name, "scope": scope }).to_string();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/keys")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(payload))
        .expect("req");
    let (status, body) = send_json(&app.router, req).await;
    assert_eq!(status, StatusCode::CREATED);
    (
        body["id"].as_str().expect("id").to_string(),
        body["raw_key"].as_str().expect("raw_key").to_string(),
    )
}

#[tokio::test]
async fn test_health_is_public() {
    let app = setup_app(PulseConfig::default()).await;
    let req = Request::builder()
        .uri("/api/v1/health")
        .body(Body::empty())
        .expect("req");
    let (status, body) = send_json(&app.router, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["quick_check_ok"], true);
}

#[tokio::test]
async fn test_auth_rejects_missing_and_invalid_key_and_enforces_scopes() {
    let app = setup_app(PulseConfig::default()).await;
    let (_, ingest_key) = create_scoped_key(&app, "ingestor", "ingest").await;
    let (_, read_key) = create_scoped_key(&app, "reader", "read").await;

    let missing = Request::builder()
        .uri("/api/v1/logs")
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        send_json(&app.router, missing).await.0,
        StatusCode::UNAUTHORIZED
    );

    let invalid = Request::builder()
        .uri("/api/v1/logs")
        .header("x-api-key", "pl_live_invalid")
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        send_json(&app.router, invalid).await.0,
        StatusCode::UNAUTHORIZED
    );

    let ingest_reading = Request::builder()
        .uri("/api/v1/logs")
        .header("x-api-key", &ingest_key)
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        send_json(&app.router, ingest_reading).await.0,
        StatusCode::FORBIDDEN
    );

    let read_ingesting = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &read_key)
        .body(Body::from(r#"{"service":"api","msg":"hi"}"#))
        .expect("req");
    assert_eq!(
        send_json(&app.router, read_ingesting).await.0,
        StatusCode::FORBIDDEN
    );

    let read_keys = Request::builder()
        .uri("/api/v1/keys")
        .header("x-api-key", &read_key)
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        send_json(&app.router, read_keys).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn test_api_keys_crud_and_revocation() {
    let app = setup_app(PulseConfig::default()).await;
    let (key_id, read_key) = create_scoped_key(&app, "ops-read", "read").await;

    let list_req = Request::builder()
        .uri("/api/v1/keys")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let (status, keys_body) = send_json(&app.router, list_req).await;
    assert_eq!(status, StatusCode::OK);
    let keys = keys_body.as_array().expect("array");
    assert!(keys.len() >= 2);
    for entry in keys {
        assert!(entry.get("key_hash").is_none());
        assert!(entry.get("raw_key").is_none());
    }

    let ok_req = Request::builder()
        .uri("/api/v1/logs")
        .header("x-api-key", &read_key)
        .body(Body::empty())
        .expect("req");
    assert_eq!(send_json(&app.router, ok_req).await.0, StatusCode::OK);

    let rev_req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/keys/{key_id}"))
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    assert_eq!(send_json(&app.router, rev_req).await.0, StatusCode::OK);

    let after_req = Request::builder()
        .uri("/api/v1/logs")
        .header("x-api-key", &read_key)
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        send_json(&app.router, after_req).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn test_ingest_json_batch_single_and_raw_lines_with_secret_redaction() {
    let app = setup_app(PulseConfig::default()).await;
    let fake_stripe = format!("{}_{}", "sk_live", "51AbCdEfGhIjKlMnOpQrStUvWx");

    let batch_body = json!({
        "events": [
            { "service": "web", "level": "INFO", "path": "/health", "status": 200, "latency_ms": 1.0, "msg": "ok" },
            { "service": "pay", "level": "ERROR", "path": "/charge", "status": 502, "msg": format!("key={fake_stripe}") }
        ]
    });
    let req1 = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(batch_body.to_string()))
        .expect("req");
    let (s1, b1) = send_json(&app.router, req1).await;
    assert_eq!(s1, StatusCode::ACCEPTED);
    assert_eq!(b1["accepted"], 2);
    assert_eq!(b1["noise_filtered"], 1);

    let single_body = json!({ "service": "api", "level": "INFO", "msg": "single event" });
    let req2 = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(single_body.to_string()))
        .expect("req");
    assert_eq!(send_json(&app.router, req2).await.0, StatusCode::ACCEPTED);

    let raw_lines = json!({
        "service": "nginx",
        "env": "prod",
        "lines": [
            r#"203.0.113.5 - - [25/Dec/2026:12:00:00 +0000] "GET /api/orders HTTP/1.1" 200 128 "-" "curl/8""#
        ]
    });
    let req3 = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(raw_lines.to_string()))
        .expect("req");
    assert_eq!(send_json(&app.router, req3).await.0, StatusCode::ACCEPTED);

    app.state.writer.flush().await.expect("flush");

    let logs_req = Request::builder()
        .uri("/api/v1/logs?q=service:pay")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let (status, logs) = send_json(&app.router, logs_req).await;
    assert_eq!(status, StatusCode::OK);
    let msg = logs["items"][0]["message"].as_str().expect("msg");
    assert!(!msg.contains(&fake_stripe));
    assert!(msg.contains("[REDACTED:STRIPE_KEY]"));
}

#[tokio::test]
async fn test_ingest_gzip_compressed_payload() {
    let app = setup_app(PulseConfig::default()).await;
    let json_bytes =
        json!({ "events": [{ "service": "gz-api", "level": "INFO", "msg": "hello gzip" }] })
            .to_string();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(json_bytes.as_bytes()).expect("gz write");
    let compressed = encoder.finish().expect("gz finish");

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_ENCODING, "gzip")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(compressed))
        .expect("req");
    let (status, body) = send_json(&app.router, req).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["accepted"], 1);
}

#[tokio::test]
async fn test_ingest_limits_batch_size_and_body_size() {
    let cfg = PulseConfig {
        max_body_bytes: 2048,
        ..PulseConfig::default()
    };
    let app = setup_app(cfg).await;

    let too_many: Vec<Value> = (0..1001)
        .map(|i| json!({ "msg": format!("e{i}") }))
        .collect();
    let req_batch = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(json!({ "events": too_many }).to_string()))
        .expect("req");
    let resp_batch = app
        .router
        .clone()
        .oneshot(req_batch)
        .await
        .expect("oneshot");
    assert_eq!(resp_batch.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let cfg2 = PulseConfig::default();
    let app2 = setup_app(cfg2).await;
    let req_1001 = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app2.admin_key)
        .body(Body::from(json!({ "events": too_many }).to_string()))
        .expect("req");
    assert_eq!(
        send_json(&app2.router, req_1001).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn test_query_parser_filters_json_meta_and_fts_injection_safety() {
    let app = setup_app(PulseConfig::default()).await;
    let now = Utc::now().timestamp_millis();
    let payload = json!({
        "events": [
            {
                "ts_ms": now,
                "service": "checkout",
                "level": "ERROR",
                "method": "POST",
                "path": "/api/pay/stripe",
                "status": 502,
                "latency_ms": 1400.0,
                "provider": "stripe",
                "msg": "Gateway timeout NOT NEAR : failed"
            },
            {
                "ts_ms": now,
                "service": "checkout",
                "level": "INFO",
                "method": "GET",
                "path": "/api/cart",
                "status": 200,
                "latency_ms": 20.0,
                "provider": "paypal",
                "msg": "cart ok"
            }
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

    let q_req = Request::builder()
        .uri("/api/v1/logs?q=service%3Acheckout%20status%3A5xx%20latency%3A%3E1000%20path%3A%2Fapi%2Fpay*%20meta.provider%3Astripe%20%22Gateway%20timeout%20NOT%20NEAR%20%3A%22")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let (status, body) = send_json(&app.router, q_req).await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["status_code"], 502);
}

#[tokio::test]
async fn test_composite_cursor_pagination_with_equal_timestamps() {
    let app = setup_app(PulseConfig::default()).await;
    let fixed_ts = 1_766_701_200_000i64;
    let events: Vec<Value> = (0..5)
        .map(|i| json!({ "ts_ms": fixed_ts, "service": "api", "level": "INFO", "msg": format!("ev-{i}") }))
        .collect();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(json!({ "events": events }).to_string()))
        .expect("req");
    assert_eq!(send_json(&app.router, req).await.0, StatusCode::ACCEPTED);
    app.state.writer.flush().await.expect("flush");

    let mut collected_ids = Vec::new();
    let mut cursor: Option<String> = None;

    for _ in 0..5 {
        let uri = match &cursor {
            Some(c) => format!("/api/v1/logs?limit=2&cursor={c}"),
            None => "/api/v1/logs?limit=2".to_string(),
        };
        let page_req = Request::builder()
            .uri(uri)
            .header("x-api-key", &app.admin_key)
            .body(Body::empty())
            .expect("req");
        let (status, body) = send_json(&app.router, page_req).await;
        assert_eq!(status, StatusCode::OK);
        for item in body["items"].as_array().expect("items") {
            collected_ids.push(item["id"].as_i64().expect("id"));
        }
        cursor = body["next_cursor"].as_str().map(str::to_string);
        if cursor.is_none() {
            break;
        }
    }

    collected_ids.sort_unstable();
    collected_ids.dedup();
    assert_eq!(collected_ids.len(), 5);
}

#[tokio::test]
async fn test_bugs_list_and_patch_status() {
    let app = setup_app(PulseConfig::default()).await;
    let payload =
        json!({ "service": "billing", "level": "ERROR", "status": 500, "msg": "invoice crash" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(payload.to_string()))
        .expect("req");
    assert_eq!(send_json(&app.router, req).await.0, StatusCode::ACCEPTED);
    app.state.writer.flush().await.expect("flush");

    let list_req = Request::builder()
        .uri("/api/v1/bugs")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let (status, bugs) = send_json(&app.router, list_req).await;
    assert_eq!(status, StatusCode::OK);
    let fp = bugs[0]["fingerprint"].as_str().expect("fp").to_string();
    assert_eq!(bugs[0]["status"], "open");

    let patch_req = Request::builder()
        .method("PATCH")
        .uri(format!("/api/v1/bugs/{fp}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(r#"{"status":"resolved"}"#))
        .expect("req");
    let (patch_status, patch_body) = send_json(&app.router, patch_req).await;
    assert_eq!(patch_status, StatusCode::OK);
    assert_eq!(patch_body["status"], "resolved");

    let bad_req = Request::builder()
        .method("PATCH")
        .uri(format!("/api/v1/bugs/{fp}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(r#"{"status":"invalid"}"#))
        .expect("req");
    assert_eq!(
        send_json(&app.router, bad_req).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn test_security_leaks_anomalies_and_metrics_overview_endpoints() {
    let app = setup_app(PulseConfig::default()).await;
    let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let now = Utc::now().timestamp_millis();
    let payload = json!({
        "events": [
            { "ts_ms": now, "service": "web", "path": "/.env", "status": 404, "ip": "1.2.3.4", "msg": "probe" },
            { "ts_ms": now, "service": "api", "level": "INFO", "msg": format!("aws={fake_aws}") },
            { "ts_ms": now, "service": "api", "level": "ERROR", "status": 500, "latency_ms": 900.0, "msg": "boom" }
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

    for path in [
        "/api/v1/security",
        "/api/v1/leaks",
        "/api/v1/anomalies",
        "/api/v1/metrics/overview?window=1h",
    ] {
        let r = Request::builder()
            .uri(path)
            .header("x-api-key", &app.admin_key)
            .body(Body::empty())
            .expect("req");
        let (s, b) = send_json(&app.router, r).await;
        assert_eq!(s, StatusCode::OK, "failed on {path}");
        if path.starts_with("/api/v1/metrics") {
            assert_eq!(b["total_events"], 3);
            assert_eq!(b["error_events"], 1);
            assert_eq!(b["open_bugs"], 1);
            assert_eq!(b["secret_leaks"], 1);
        }
    }
}

#[tokio::test]
async fn test_deploy_endpoint_attributes_subsequent_bugs() {
    let app = setup_app(PulseConfig::default()).await;
    let now = Utc::now().timestamp_millis();

    let deploy_req = Request::builder()
        .method("POST")
        .uri("/api/v1/deploys")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(
            json!({ "service": "orders", "version": "v2.3.1", "ts_ms": now - 1000 }).to_string(),
        ))
        .expect("req");
    assert_eq!(
        send_json(&app.router, deploy_req).await.0,
        StatusCode::CREATED
    );

    let err_req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(
            json!({ "ts_ms": now, "service": "orders", "level": "ERROR", "msg": "panic checkout" })
                .to_string(),
        ))
        .expect("req");
    assert_eq!(
        send_json(&app.router, err_req).await.0,
        StatusCode::ACCEPTED
    );
    app.state.writer.flush().await.expect("flush");

    let bugs_req = Request::builder()
        .uri("/api/v1/bugs")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let (_, bugs) = send_json(&app.router, bugs_req).await;
    assert_eq!(bugs[0]["first_deploy_version"], "v2.3.1");
}

#[tokio::test]
async fn test_streaming_export_ndjson_with_dedup() {
    let app = setup_app(PulseConfig::default()).await;
    let payload = json!({
        "events": [
            { "service": "api", "level": "ERROR", "msg": "same error" },
            { "service": "api", "level": "ERROR", "msg": "same error" },
            { "service": "api", "level": "INFO", "msg": "unique ok" }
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

    let exp_req = Request::builder()
        .uri("/api/v1/export?format=ndjson&dedup=true")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let resp = app.router.clone().oneshot(exp_req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("bytes");
    let text = std::str::from_utf8(&body).expect("utf8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
}

#[tokio::test]
async fn test_streaming_export_csv() {
    let app = setup_app(PulseConfig::default()).await;
    let payload = json!({ "service": "api", "level": "INFO", "msg": "csv row" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(payload.to_string()))
        .expect("req");
    assert_eq!(send_json(&app.router, req).await.0, StatusCode::ACCEPTED);
    app.state.writer.flush().await.expect("flush");

    let exp_req = Request::builder()
        .uri("/api/v1/export?format=csv")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let resp = app.router.clone().oneshot(exp_req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("bytes");
    let text = std::str::from_utf8(&body).expect("utf8");
    assert!(text.starts_with("id,ts_ms,service,env,lane,level"));
    assert!(text.contains("csv row"));
}

#[tokio::test]
async fn test_streaming_export_zip_valid_archive() {
    let app = setup_app(PulseConfig::default()).await;
    let payload = json!({ "service": "api", "level": "WARN", "msg": "zipped event" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ingest")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-api-key", &app.admin_key)
        .body(Body::from(payload.to_string()))
        .expect("req");
    assert_eq!(send_json(&app.router, req).await.0, StatusCode::ACCEPTED);
    app.state.writer.flush().await.expect("flush");

    let exp_req = Request::builder()
        .uri("/api/v1/export?format=zip")
        .header("x-api-key", &app.admin_key)
        .body(Body::empty())
        .expect("req");
    let resp = app.router.clone().oneshot(exp_req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("bytes");

    let mut archive = ZipArchive::new(Cursor::new(body)).expect("valid zip");
    let mut file = archive.by_name("logs.ndjson").expect("logs.ndjson entry");
    let mut content = String::new();
    file.read_to_string(&mut content).expect("read entry");
    assert!(content.contains("zipped event"));
}

#[tokio::test]
async fn test_rate_limiter_enforces_429() {
    let cfg = PulseConfig {
        rate_limit_per_min: 2,
        ..PulseConfig::default()
    };
    let app = setup_app(cfg).await;

    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let req = Request::builder()
            .uri("/api/v1/logs")
            .header("x-api-key", &app.admin_key)
            .body(Body::empty())
            .expect("req");
        let (status, _) = send_json(&app.router, req).await;
        assert_eq!(status, expected);
    }
}

#[test]
fn test_rate_limiter_bounded_eviction() {
    let mut limiter = BoundedRateLimiter::new(10);
    for i in 0..(MAX_RATE_LIMIT_KEYS + 250) {
        assert!(limiter.check(&format!("key-{i}"), 1_000));
    }
    assert!(limiter.tracked_keys() <= MAX_RATE_LIMIT_KEYS);
}
