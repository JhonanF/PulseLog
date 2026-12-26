use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::api::{authenticate, ApiError, AppState};
use crate::db::{
    AnomalyRow, BugIncidentRow, DbReader, MetricsOverview, PaginatedLogs, SecretLeakRow,
    SecurityEventRow,
};
use crate::model::DeployMarker;
use crate::query::{decode_cursor, parse_query};
use crate::security::ApiScope;

#[derive(Debug, Deserialize)]
pub struct LogsQuery {
    pub q: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct LimitQuery {
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct WindowQuery {
    pub window: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PatchBugRequest {
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct PatchBugResponse {
    pub fingerprint: String,
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateDeployRequest {
    pub service: String,
    pub version: String,
    pub ts_ms: Option<i64>,
    pub notes: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub uptime_sec: u64,
    pub db_size_bytes: u64,
    pub quick_check_ok: bool,
}

pub async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();
    let uptime_sec = state.started_at.elapsed().as_secs();

    let (db_size_bytes, quick_check_ok) = tokio::task::spawn_blocking(move || {
        let size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
        let ok = DbReader::open(&db_path, &cfg)
            .and_then(|r| r.quick_check_ok())
            .unwrap_or(false);
        (size, ok)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(HealthResponse {
        status: if quick_check_ok { "ok" } else { "degraded" },
        uptime_sec,
        db_size_bytes,
        quick_check_ok,
    }))
}

pub async fn search_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LogsQuery>,
) -> Result<Json<PaginatedLogs>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;

    let cursor = match params.cursor.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            decode_cursor(raw).ok_or_else(|| ApiError::BadRequest("invalid cursor".to_string()))?,
        ),
        _ => None,
    };
    let ast = parse_query(params.q.as_deref().unwrap_or(""));
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let from_ms = params.from;
    let to_ms = params.to;
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let result = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.query_logs(&ast, from_ms, to_ms, cursor, limit)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(result))
}

pub async fn list_bugs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LimitQuery>,
) -> Result<Json<Vec<BugIncidentRow>>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let rows = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.list_bug_incidents(limit)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(rows))
}

pub async fn patch_bug_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(fp): Path<String>,
    Json(body): Json<PatchBugRequest>,
) -> Result<Json<PatchBugResponse>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;
    let status = body.status.trim().to_ascii_lowercase();
    if !matches!(status.as_str(), "open" | "resolved" | "muted") {
        return Err(ApiError::BadRequest(
            "status must be one of: open, resolved, muted".to_string(),
        ));
    }

    let updated = state
        .writer
        .update_bug_status(fp.clone(), status.clone())
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    if !updated {
        return Err(ApiError::NotFound(format!("bug '{fp}' not found")));
    }

    Ok(Json(PatchBugResponse {
        fingerprint: fp,
        status,
    }))
}

pub async fn list_security(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LimitQuery>,
) -> Result<Json<Vec<SecurityEventRow>>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let rows = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.list_security_events(limit)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(rows))
}

pub async fn list_leaks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LimitQuery>,
) -> Result<Json<Vec<SecretLeakRow>>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let rows = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.list_secret_leaks(limit)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(rows))
}

pub async fn list_anomalies(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LimitQuery>,
) -> Result<Json<Vec<AnomalyRow>>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let rows = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.list_anomalies(limit)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(rows))
}

pub async fn metrics_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<WindowQuery>,
) -> Result<Json<MetricsOverview>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;
    let window_ms = match params.window.as_deref().unwrap_or("1h") {
        "15m" => 15 * 60_000,
        "1h" => 60 * 60_000,
        "24h" => 24 * 60 * 60_000,
        "7d" => 7 * 24 * 60 * 60_000,
        _ => {
            return Err(ApiError::BadRequest(
                "window must be one of: 15m, 1h, 24h, 7d".to_string(),
            ))
        }
    };

    let now_ms = Utc::now().timestamp_millis();
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let overview = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.metrics_overview(window_ms, now_ms)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(overview))
}

pub async fn create_deploy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateDeployRequest>,
) -> Result<(StatusCode, Json<DeployMarker>), ApiError> {
    authenticate(&state, &headers, ApiScope::Ingest)?;
    let service = body.service.trim();
    let version = body.version.trim();
    if service.is_empty() || version.is_empty() {
        return Err(ApiError::BadRequest(
            "service and version are required".to_string(),
        ));
    }

    let marker = DeployMarker {
        service: service.to_string(),
        version: version.to_string(),
        ts_ms: body.ts_ms.unwrap_or_else(|| Utc::now().timestamp_millis()),
        notes: body.notes,
    };

    state
        .writer
        .record_deploy(marker.clone())
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok((StatusCode::CREATED, Json(marker)))
}
