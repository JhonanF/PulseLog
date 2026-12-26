use std::sync::RwLock;

use chrono::Utc;
use rand::RngCore;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::db::AsyncWriterHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiScope {
    Ingest,
    Read,
    Admin,
}

impl ApiScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            ApiScope::Ingest => "ingest",
            ApiScope::Read => "read",
            ApiScope::Admin => "admin",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ingest" => Some(ApiScope::Ingest),
            "read" => Some(ApiScope::Read),
            "admin" => Some(ApiScope::Admin),
            _ => None,
        }
    }

    pub fn allows(self, required: ApiScope) -> bool {
        matches!(self, ApiScope::Admin) || self == required
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub name: String,
    pub key_prefix: String,
    pub scopes: String,
    pub created_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreatedApiKey {
    pub id: String,
    pub name: String,
    pub key_prefix: String,
    pub scopes: String,
    pub created_at_ms: i64,
    pub raw_key: String,
}

#[derive(Debug, Clone)]
pub struct AuthIdentity {
    pub key_id: String,
    pub scope: ApiScope,
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing or invalid API key")]
    Unauthorized,
    #[error("insufficient API key scope")]
    Forbidden,
}

struct CachedKey {
    id: String,
    hash_bytes: [u8; 32],
    scope: ApiScope,
}

pub struct KeyVerifier {
    keys: RwLock<Vec<CachedKey>>,
}

impl Default for KeyVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyVerifier {
    pub fn new() -> Self {
        Self {
            keys: RwLock::new(Vec::new()),
        }
    }

    pub fn reload_from_conn(&self, conn: &Connection) -> rusqlite::Result<usize> {
        let mut stmt = conn.prepare(
            "
            SELECT id, key_hash, scopes
            FROM api_keys
            WHERE revoked_at_ms IS NULL
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let hash_hex: String = row.get(1)?;
            let scope_raw: String = row.get(2)?;
            Ok((id, hash_hex, scope_raw))
        })?;

        let mut loaded = Vec::new();
        for item in rows {
            let (id, hash_hex, scope_raw) = item?;
            let Ok(bytes) = hex::decode(&hash_hex) else {
                continue;
            };
            let Ok(hash_bytes) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                continue;
            };
            let Some(scope) = ApiScope::parse(&scope_raw) else {
                continue;
            };
            loaded.push(CachedKey {
                id,
                hash_bytes,
                scope,
            });
        }

        let count = loaded.len();
        if let Ok(mut guard) = self.keys.write() {
            *guard = loaded;
        }
        Ok(count)
    }

    pub fn verify(&self, raw_key: &str, required: ApiScope) -> Result<AuthIdentity, AuthError> {
        let trimmed = raw_key.trim();
        if trimmed.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let incoming = hash_api_key_bytes(trimmed);

        let guard = self.keys.read().map_err(|_| AuthError::Unauthorized)?;
        let mut matched: Option<(String, ApiScope)> = None;

        // Always scan every cached key so comparison time does not leak match position.
        for key in guard.iter() {
            if bool::from(incoming.ct_eq(&key.hash_bytes)) {
                matched = Some((key.id.clone(), key.scope));
            }
        }

        let (key_id, scope) = matched.ok_or(AuthError::Unauthorized)?;
        if !scope.allows(required) {
            return Err(AuthError::Forbidden);
        }
        Ok(AuthIdentity { key_id, scope })
    }
}

pub fn hash_api_key_bytes(raw: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hasher.finalize().into()
}

pub fn hash_api_key_hex(raw: &str) -> String {
    hex::encode(hash_api_key_bytes(raw))
}

pub fn generate_raw_api_key() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("pl_live_{}", hex::encode(bytes))
}

pub fn generate_key_id() -> String {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("key_{}", hex::encode(bytes))
}

pub fn key_prefix(raw: &str) -> String {
    let end = raw.len().min(12);
    raw[..end].to_string()
}

pub async fn bootstrap_admin_key(
    writer: &AsyncWriterHandle,
    reader_conn: &Connection,
    env_key: Option<&str>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let active_admin_count: i64 = reader_conn.query_row(
        "SELECT COUNT(*) FROM api_keys WHERE scopes = 'admin' AND revoked_at_ms IS NULL",
        [],
        |row| row.get(0),
    )?;
    if active_admin_count > 0 {
        return Ok(None);
    }

    let (raw_key, generated) = match env_key.map(str::trim).filter(|s| !s.is_empty()) {
        Some(k) => (k.to_string(), false),
        None => (generate_raw_api_key(), true),
    };

    let id = generate_key_id();
    let prefix = key_prefix(&raw_key);
    let key_hash = hash_api_key_hex(&raw_key);
    let created_at_ms = Utc::now().timestamp_millis();

    writer
        .create_api_key(
            id,
            "bootstrap-admin".to_string(),
            prefix,
            key_hash,
            ApiScope::Admin.as_str().to_string(),
            created_at_ms,
        )
        .await?;

    if generated {
        Ok(Some(raw_key))
    } else {
        Ok(None)
    }
}
