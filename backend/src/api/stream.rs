use std::convert::Infallible;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use serde::{Deserialize, Serialize};
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

use crate::api::{authenticate, ApiError, AppState};
use crate::model::TriagedEvent;
use crate::security::ApiScope;

#[derive(Debug, Clone, Serialize)]
pub struct LiveLogEvent {
    pub ts_ms: i64,
    pub service: String,
    pub env: String,
    pub lane: String,
    pub level: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status_code: Option<u16>,
    pub latency_ms: Option<f64>,
    pub trace_id: Option<String>,
    pub fingerprint: String,
    pub message: String,
    pub has_leak: bool,
    pub attack_type: Option<String>,
    pub anomaly_kind: Option<String>,
}

impl LiveLogEvent {
    pub fn from_triaged(triaged: &TriagedEvent) -> Self {
        let ev = &triaged.event;
        Self {
            ts_ms: ev.ts_ms,
            service: ev.service.clone(),
            env: ev.env.clone(),
            lane: triaged.lane.as_str().to_string(),
            level: ev.level.as_str().to_string(),
            method: ev.method.clone(),
            path: ev.path.clone(),
            status_code: ev.status_code,
            latency_ms: ev.latency_ms,
            trace_id: ev.trace_id.clone(),
            fingerprint: ev.fingerprint.clone(),
            message: ev.message.clone(),
            has_leak: !triaged.leaks.is_empty(),
            attack_type: triaged.security.as_ref().map(|s| s.attack_type.clone()),
            anomaly_kind: triaged.anomaly.as_ref().map(|a| a.anomaly_kind.clone()),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct StreamQuery {
    pub service: Option<String>,
    pub lane: Option<String>,
    pub level: Option<String>,
}

pub async fn stream_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    authenticate(&state, &headers, ApiScope::Read)?;

    let service_filter = query
        .service
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let lane_filter = query
        .lane
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let level_filter = query
        .level
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    let rx = state.live_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |item| match item {
        Ok(evt) => {
            if let Some(ref svc) = service_filter {
                if &evt.service != svc {
                    return None;
                }
            }
            if let Some(ref lane) = lane_filter {
                if &evt.lane != lane {
                    return None;
                }
            }
            if let Some(ref level) = level_filter {
                if &evt.level != level {
                    return None;
                }
            }
            Event::default().event("log").json_data(&evt).ok().map(Ok)
        }
        Err(BroadcastStreamRecvError::Lagged(skipped)) => Some(Ok(Event::default()
            .event("lagged")
            .data(skipped.to_string()))),
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}
