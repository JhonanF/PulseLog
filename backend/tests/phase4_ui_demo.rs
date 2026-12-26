use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use tempfile::tempdir;
use tower::ServiceExt;

use pulselog::api::{build_router_with_options, AppStateInner};
use pulselog::cli::demo::seed_demo_if_empty;
use pulselog::config::PulseConfig;
use pulselog::db::{AsyncWriterHandle, DbReader};
use pulselog::security::{bootstrap_admin_key, KeyVerifier};

#[tokio::test]
async fn test_embedded_ui_serves_index_and_respects_no_ui() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("ui_test.db");
    let cfg = PulseConfig::default();
    let writer = AsyncWriterHandle::spawn(db_path.clone(), cfg.clone()).expect("writer");
    let keys = KeyVerifier::new();
    {
        let reader = DbReader::open(&db_path, &cfg).expect("reader");
        let _ = bootstrap_admin_key(&writer, reader.conn(), None)
            .await
            .expect("bootstrap");
        keys.reload_from_conn(reader.conn()).expect("reload");
    }
    let state = Arc::new(AppStateInner::new(db_path, cfg, writer, keys));

    let ui_router = build_router_with_options(state.clone(), true);
    let resp = ui_router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/html"));
    let body = to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("bytes");
    let html = std::str::from_utf8(&body).expect("utf8");
    assert!(html.contains("PulseLog"));

    let missing_api = ui_router
        .oneshot(
            Request::builder()
                .uri("/api/v1/does-not-exist")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(missing_api.status(), StatusCode::NOT_FOUND);

    let api_only = build_router_with_options(state, false);
    let no_ui_resp = api_only
        .oneshot(
            Request::builder()
                .uri("/")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(no_ui_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_demo_seed_populates_all_triage_lanes_idempotently() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("demo_test.db");
    let cfg = PulseConfig::default();
    let writer = AsyncWriterHandle::spawn(db_path.clone(), cfg.clone()).expect("writer");
    let keys = KeyVerifier::new();
    let state = Arc::new(AppStateInner::new(
        db_path.clone(),
        cfg.clone(),
        writer.clone(),
        keys,
    ));

    let seeded_first = seed_demo_if_empty(&db_path, &cfg, &writer, &state.xray, &state.triage)
        .await
        .expect("seed 1");
    assert!(seeded_first > 0);

    let seeded_second = seed_demo_if_empty(&db_path, &cfg, &writer, &state.xray, &state.triage)
        .await
        .expect("seed 2");
    assert_eq!(seeded_second, 0);

    let reader = DbReader::open(&db_path, &cfg).expect("reader");
    let stats = reader.get_summary_stats().expect("stats");
    assert!(stats.noise_events >= 16);
    assert!(stats.bug_incidents >= 1);
    assert!(stats.security_events >= 3);
    assert!(stats.secret_leaks >= 1);
    assert!(stats.anomalies >= 2);
}
