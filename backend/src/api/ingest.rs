use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::api::stream::LiveLogEvent;
use crate::api::{authenticate, ApiError, AppState};
use crate::db::WriterError;
use crate::model::Lane;
use crate::security::ApiScope;

const MAX_BATCH_EVENTS: usize = 1_000;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum IngestPayload {
    Events {
        events: Vec<Value>,
    },
    Lines {
        lines: Vec<String>,
        service: Option<String>,
        env: Option<String>,
    },
    Single(Value),
}

#[derive(Debug, Serialize)]
pub struct IngestResponse {
    pub accepted: usize,
    pub noise_filtered: usize,
}

pub async fn ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<IngestPayload>,
) -> Result<(StatusCode, Json<IngestResponse>), ApiError> {
    authenticate(&state, &headers, ApiScope::Ingest)?;
    let now_ms = Utc::now().timestamp_millis();

    let raw_items: Vec<(String, String, String)> = match payload {
        IngestPayload::Events { events } => {
            if events.is_empty() || events.len() > MAX_BATCH_EVENTS {
                return Err(ApiError::BadRequest(format!(
                    "batch must contain between 1 and {MAX_BATCH_EVENTS} events"
                )));
            }
            let mut out = Vec::with_capacity(events.len());
            for ev in events {
                if !ev.is_object() {
                    return Err(ApiError::BadRequest(
                        "each event must be a JSON object".to_string(),
                    ));
                }
                let serialized = serde_json::to_string(&ev)
                    .map_err(|e| ApiError::BadRequest(format!("invalid event JSON: {e}")))?;
                out.push((serialized, "app".to_string(), "prod".to_string()));
            }
            out
        }
        IngestPayload::Lines {
            lines,
            service,
            env,
        } => {
            if lines.is_empty() || lines.len() > MAX_BATCH_EVENTS {
                return Err(ApiError::BadRequest(format!(
                    "batch must contain between 1 and {MAX_BATCH_EVENTS} lines"
                )));
            }
            let svc = service.unwrap_or_else(|| "app".to_string());
            let env_name = env.unwrap_or_else(|| "prod".to_string());
            lines
                .into_iter()
                .map(|line| (line, svc.clone(), env_name.clone()))
                .collect()
        }
        IngestPayload::Single(value) => {
            if !value.is_object() {
                return Err(ApiError::BadRequest(
                    "payload must be a JSON object, {events: [...]}, or {lines: [...]}".to_string(),
                ));
            }
            let serialized = serde_json::to_string(&value)
                .map_err(|e| ApiError::BadRequest(format!("invalid event JSON: {e}")))?;
            vec![(serialized, "app".to_string(), "prod".to_string())]
        }
    };

    let mut triaged_batch = Vec::with_capacity(raw_items.len());
    let mut noise_filtered = 0usize;

    {
        let mut triage = state
            .triage
            .lock()
            .map_err(|_| ApiError::Internal("triage lock poisoned".to_string()))?;

        for (raw_line, default_service, default_env) in raw_items {
            let (parsed, leaks) =
                state
                    .xray
                    .inspect(&raw_line, None, &default_service, &default_env, now_ms);
            let triaged = triage.triage(parsed, leaks);
            if triaged.lane == Lane::Noise {
                noise_filtered += 1;
            }
            triaged_batch.push(triaged);
        }
    }

    let accepted = triaged_batch.len();
    for item in triaged_batch {
        let live_evt = (item.lane != Lane::Noise).then(|| LiveLogEvent::from_triaged(&item));
        if let Err(err) = state.writer.try_send(item) {
            return match err {
                WriterError::ChannelFull => Err(ApiError::RateLimited(
                    "ingestion buffer is full; retry shortly".to_string(),
                )),
                other => Err(ApiError::Internal(other.to_string())),
            };
        }
        if let Some(evt) = live_evt {
            let _ = state.live_tx.send(evt);
        }
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(IngestResponse {
            accepted,
            noise_filtered,
        }),
    ))
}
