use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::alerts::{
    compute_daily_digest, deliver_notification, validate_url_syntax, AlertHistoryRow,
    AlertNotification, AlertRuleRow, DailyDigest,
};
use crate::api::{authenticate, ApiError, AppState};
use crate::db::DbReader;
use crate::security::ApiScope;

#[derive(Debug, Deserialize)]
pub struct CreateAlertRuleRequest {
    pub name: String,
    pub service: Option<String>,
    pub condition_type: String,
    pub threshold: f64,
    pub window_sec: Option<i64>,
    pub cooldown_sec: Option<i64>,
    pub webhook_url: String,
    pub enabled: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct DeleteAlertResponse {
    pub id: String,
    pub deleted: bool,
}

#[derive(Debug, Serialize)]
pub struct TestAlertResponse {
    pub delivered: bool,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    pub limit: Option<usize>,
}

pub async fn list_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AlertRuleRow>>, ApiError> {
    authenticate(&state, &headers, ApiScope::Admin)?;
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let rows = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.list_alert_rules()
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(rows))
}

pub async fn create_alert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateAlertRuleRequest>,
) -> Result<(StatusCode, Json<AlertRuleRow>), ApiError> {
    authenticate(&state, &headers, ApiScope::Admin)?;

    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name is required".to_string()));
    }
    let condition_type = body.condition_type.trim().to_ascii_lowercase();
    if !matches!(
        condition_type.as_str(),
        "error_rate"
            | "error_count"
            | "status_count"
            | "latency_p95"
            | "security_count"
            | "secret_leak"
    ) {
        return Err(ApiError::BadRequest(
            "condition_type must be one of: error_rate, error_count, status_count, latency_p95, security_count, secret_leak"
                .to_string(),
        ));
    }
    if !body.threshold.is_finite() || body.threshold <= 0.0 {
        return Err(ApiError::BadRequest(
            "threshold must be a positive finite number".to_string(),
        ));
    }

    validate_url_syntax(&body.webhook_url, state.config.allow_private_webhooks)
        .map_err(ApiError::BadRequest)?;

    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let rule = AlertRuleRow {
        id: format!("alt_{}", hex::encode(nonce)),
        name: name.to_string(),
        service: body
            .service
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        condition_type,
        threshold: body.threshold,
        window_sec: body.window_sec.unwrap_or(60).clamp(10, 86_400),
        cooldown_sec: body.cooldown_sec.unwrap_or(300).clamp(1, 86_400),
        webhook_url: body.webhook_url.trim().to_string(),
        enabled: body.enabled.unwrap_or(true),
        last_fired_ms: None,
    };

    state
        .writer
        .create_alert_rule(rule.clone())
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok((StatusCode::CREATED, Json(rule)))
}

pub async fn delete_alert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteAlertResponse>, ApiError> {
    authenticate(&state, &headers, ApiScope::Admin)?;
    let deleted = state
        .writer
        .delete_alert_rule(id.clone())
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    if !deleted {
        return Err(ApiError::NotFound(format!("alert rule '{id}' not found")));
    }
    Ok(Json(DeleteAlertResponse { id, deleted: true }))
}

pub async fn test_alert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<TestAlertResponse>, ApiError> {
    authenticate(&state, &headers, ApiScope::Admin)?;
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();
    let id_clone = id.clone();

    let rule = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.get_alert_rule(&id_clone)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .ok_or_else(|| ApiError::NotFound(format!("alert rule '{id}' not found")))?;

    let now_ms = Utc::now().timestamp_millis();
    let notif = AlertNotification {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        service: rule.service.unwrap_or_else(|| "all".to_string()),
        severity: "INFO".to_string(),
        title: format!("Test alert: {}", rule.name),
        summary: "PulseLog webhook connectivity check".to_string(),
        ts_ms: now_ms,
    };

    let (delivered, payload_json, error_msg) = match deliver_notification(
        &state.http_client,
        &rule.webhook_url,
        &state.config.webhook_secret,
        &notif,
        state.config.allow_private_webhooks,
    )
    .await
    {
        Ok(payload) => (true, payload, None),
        Err(err) => {
            let fallback = serde_json::to_string(&notif).unwrap_or_else(|_| "{}".to_string());
            (false, fallback, Some(err))
        }
    };

    let _ = state
        .writer
        .record_alert_delivery(crate::db::AlertDeliveryRecord {
            rule_id: rule.id,
            ts_ms: now_ms,
            severity: "INFO".to_string(),
            summary: notif.summary,
            payload_json,
            delivered,
            error_msg: error_msg.clone(),
            update_last_fired: false,
        })
        .await;

    Ok(Json(TestAlertResponse {
        delivered,
        error: error_msg,
    }))
}

pub async fn alert_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HistoryQuery>,
) -> Result<Json<Vec<AlertHistoryRow>>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let rows = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.list_alert_history(limit)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(rows))
}

pub async fn daily_digest(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DailyDigest>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;
    let now_ms = Utc::now().timestamp_millis();
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let digest = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        compute_daily_digest(&reader, now_ms)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(digest))
}
