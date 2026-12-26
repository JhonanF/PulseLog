pub mod alerts;
pub mod export;
pub mod ingest;
pub mod keys;
pub mod search;
pub mod stream;
pub mod ui;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Serialize;
use tokio::sync::broadcast;
use tower_http::cors::CorsLayer;
use tower_http::decompression::RequestDecompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;

use crate::alerts::build_http_client;
use crate::api::stream::LiveLogEvent;
use crate::config::PulseConfig;
use crate::db::AsyncWriterHandle;
use crate::security::{ApiScope, AuthError, AuthIdentity, BoundedRateLimiter, KeyVerifier};
use crate::triage::TriageEngine;
use crate::xray::XRayEngine;

const LIVE_BROADCAST_CAPACITY: usize = 512;

pub struct AppStateInner {
    pub db_path: PathBuf,
    pub config: PulseConfig,
    pub writer: AsyncWriterHandle,
    pub xray: XRayEngine,
    pub triage: Mutex<TriageEngine>,
    pub keys: KeyVerifier,
    pub rate_limiter: Mutex<BoundedRateLimiter>,
    pub live_tx: broadcast::Sender<LiveLogEvent>,
    pub http_client: reqwest::Client,
    pub started_at: Instant,
}

pub type AppState = Arc<AppStateInner>;

impl AppStateInner {
    pub fn new(
        db_path: PathBuf,
        config: PulseConfig,
        writer: AsyncWriterHandle,
        keys: KeyVerifier,
    ) -> Self {
        let noise_paths = config.noise_paths.clone();
        let rate_limit = config.rate_limit_per_min;
        let ip_salt = config.ip_salt.clone();
        let (live_tx, _) = broadcast::channel(LIVE_BROADCAST_CAPACITY);
        Self {
            db_path,
            config,
            writer,
            xray: XRayEngine::new(ip_salt),
            triage: Mutex::new(TriageEngine::new(noise_paths)),
            keys,
            rate_limiter: Mutex::new(BoundedRateLimiter::new(rate_limit)),
            live_tx,
            http_client: build_http_client(),
            started_at: Instant::now(),
        }
    }
}

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound(String),
    RateLimited(String),
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg, retry_after) = match &self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m.as_str(), false),
            ApiError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m.as_str(), false),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m.as_str(), false),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, m.as_str(), false),
            ApiError::RateLimited(m) => (StatusCode::TOO_MANY_REQUESTS, m.as_str(), true),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m.as_str(), false),
        };
        let mut resp = (status, Json(ErrorBody { error: msg })).into_response();
        if retry_after {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
        }
        resp
    }
}

impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::Unauthorized => ApiError::Unauthorized(err.to_string()),
            AuthError::Forbidden => ApiError::Forbidden(err.to_string()),
        }
    }
}

pub fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    required_scope: ApiScope,
) -> Result<AuthIdentity, ApiError> {
    let raw_key = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("missing X-API-Key header".to_string()))?;

    let identity = state.keys.verify(raw_key, required_scope)?;
    let now_ms = Utc::now().timestamp_millis();

    let allowed = state
        .rate_limiter
        .lock()
        .map_err(|_| ApiError::Internal("rate limiter lock poisoned".to_string()))?
        .check(&identity.key_id, now_ms);

    if !allowed {
        return Err(ApiError::RateLimited("rate limit exceeded".to_string()));
    }
    Ok(identity)
}

pub fn build_router(state: AppState) -> Router {
    build_router_with_options(state, true)
}

pub fn build_router_with_options(state: AppState, enable_ui: bool) -> Router {
    let max_body = state.config.max_body_bytes;

    let router = Router::new()
        .route("/api/v1/health", get(search::health))
        .route("/api/v1/ingest", post(ingest::ingest))
        .route("/api/v1/deploys", post(search::create_deploy))
        .route("/api/v1/logs", get(search::search_logs))
        .route("/api/v1/logs/stream", get(stream::stream_logs))
        .route("/api/v1/bugs", get(search::list_bugs))
        .route("/api/v1/bugs/{fp}", patch(search::patch_bug_status))
        .route("/api/v1/security", get(search::list_security))
        .route("/api/v1/leaks", get(search::list_leaks))
        .route("/api/v1/anomalies", get(search::list_anomalies))
        .route("/api/v1/metrics/overview", get(search::metrics_overview))
        .route("/api/v1/digest", get(alerts::daily_digest))
        .route("/api/v1/export", get(export::export_logs))
        .route(
            "/api/v1/alerts",
            get(alerts::list_alerts).post(alerts::create_alert),
        )
        .route("/api/v1/alerts/history", get(alerts::alert_history))
        .route("/api/v1/alerts/{id}", delete(alerts::delete_alert))
        .route("/api/v1/alerts/{id}/test", post(alerts::test_alert))
        .route("/api/v1/keys", get(keys::list_keys).post(keys::create_key))
        .route("/api/v1/keys/{id}", delete(keys::revoke_key))
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(RequestDecompressionLayer::new())
        .layer(CorsLayer::permissive())
        .with_state(state);

    if enable_ui {
        router.fallback(ui::serve_ui)
    } else {
        router
    }
}
