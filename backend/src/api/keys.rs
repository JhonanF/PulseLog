use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::api::{authenticate, ApiError, AppState};
use crate::db::DbReader;
use crate::security::auth::{generate_key_id, key_prefix};
use crate::security::{
    generate_raw_api_key, hash_api_key_hex, ApiKeyRecord, ApiScope, CreatedApiKey,
};

#[derive(Debug, Deserialize)]
pub struct CreateKeyRequest {
    pub name: String,
    pub scope: String,
}

#[derive(Debug, Serialize)]
pub struct RevokeKeyResponse {
    pub id: String,
    pub revoked: bool,
}

pub async fn list_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ApiKeyRecord>>, ApiError> {
    authenticate(&state, &headers, ApiScope::Admin)?;
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();

    let rows = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path, &cfg)?;
        reader.list_api_keys()
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(rows))
}

pub async fn create_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateKeyRequest>,
) -> Result<(StatusCode, Json<CreatedApiKey>), ApiError> {
    authenticate(&state, &headers, ApiScope::Admin)?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name is required".to_string()));
    }
    let scope = ApiScope::parse(&body.scope).ok_or_else(|| {
        ApiError::BadRequest("scope must be one of: ingest, read, admin".to_string())
    })?;

    let id = generate_key_id();
    let raw_key = generate_raw_api_key();
    let prefix = key_prefix(&raw_key);
    let key_hash = hash_api_key_hex(&raw_key);
    let created_at_ms = Utc::now().timestamp_millis();

    state
        .writer
        .create_api_key(
            id.clone(),
            name.to_string(),
            prefix.clone(),
            key_hash,
            scope.as_str().to_string(),
            created_at_ms,
        )
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    reload_keys(&state).await?;

    Ok((
        StatusCode::CREATED,
        Json(CreatedApiKey {
            id,
            name: name.to_string(),
            key_prefix: prefix,
            scopes: scope.as_str().to_string(),
            created_at_ms,
            raw_key,
        }),
    ))
}

pub async fn revoke_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<RevokeKeyResponse>, ApiError> {
    authenticate(&state, &headers, ApiScope::Admin)?;
    let revoked_at_ms = Utc::now().timestamp_millis();

    let revoked = state
        .writer
        .revoke_api_key(id.clone(), revoked_at_ms)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    if !revoked {
        return Err(ApiError::NotFound(format!("active key '{id}' not found")));
    }

    reload_keys(&state).await?;

    Ok(Json(RevokeKeyResponse { id, revoked: true }))
}

async fn reload_keys(state: &AppState) -> Result<(), ApiError> {
    let db_path = state.db_path.clone();
    let cfg = state.config.clone();
    let state_clone = state.clone();

    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let reader = DbReader::open(&db_path, &cfg).map_err(|e| e.to_string())?;
        state_clone
            .keys
            .reload_from_conn(reader.conn())
            .map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
    .map_err(ApiError::Internal)
}
