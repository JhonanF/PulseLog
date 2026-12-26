use std::path::Path;
use std::sync::Mutex;

use chrono::Utc;
use serde_json::json;

use crate::config::PulseConfig;
use crate::db::{AsyncWriterHandle, DbReader};
use crate::model::DeployMarker;
use crate::triage::TriageEngine;
use crate::xray::XRayEngine;

pub async fn seed_demo_if_empty(
    db_path: &Path,
    config: &PulseConfig,
    writer: &AsyncWriterHandle,
    xray: &XRayEngine,
    triage_mutex: &Mutex<TriageEngine>,
) -> Result<usize, Box<dyn std::error::Error>> {
    let db_path_owned = db_path.to_path_buf();
    let cfg_clone = config.clone();
    let existing = tokio::task::spawn_blocking(move || {
        let reader = DbReader::open(&db_path_owned, &cfg_clone)?;
        reader.get_summary_stats().map(|s| s.total_events)
    })
    .await??;

    if existing > 0 {
        return Ok(0);
    }

    let now = Utc::now().timestamp_millis();
    writer
        .record_deploy(DeployMarker {
            service: "checkout-api".to_string(),
            version: "v1.4.2".to_string(),
            ts_ms: now - 180_000,
            notes: Some("Stripe retry refactor".to_string()),
        })
        .await?;
    writer
        .record_deploy(DeployMarker {
            service: "auth-service".to_string(),
            version: "v2.1.0".to_string(),
            ts_ms: now - 300_000,
            notes: Some("Token refresh rotation".to_string()),
        })
        .await?;

    let mut samples: Vec<(i64, String, Option<String>)> = Vec::new();

    for i in 0..16 {
        let ts = now - 240_000 + i * 8_000;
        samples.push((
            ts,
            json!({
                "ts_ms": ts,
                "service": "checkout-api",
                "method": "GET",
                "path": "/health",
                "status": 200,
                "latency_ms": 1.8,
                "msg": "ok"
            })
            .to_string(),
            None,
        ));
        samples.push((
            ts + 500,
            json!({
                "ts_ms": ts + 500,
                "service": "checkout-api",
                "method": "GET",
                "path": "/api/orders",
                "status": 200,
                "latency_ms": 42.0 + (i % 5) as f64 * 3.0,
                "provider": "stripe",
                "trace_id": format!("trc_ord_{i:03}"),
                "msg": "listed orders"
            })
            .to_string(),
            None,
        ));
    }

    samples.push((
        now - 105_000,
        json!({
            "ts_ms": now - 105_000,
            "service": "checkout-api",
            "level": "INFO",
            "method": "GET",
            "path": "/api/orders",
            "status": 200,
            "latency_ms": 2450.0,
            "provider": "stripe",
            "msg": "listed orders slowly"
        })
        .to_string(),
        None,
    ));

    samples.push((
        now - 95_000,
        r#"{"ts_ms": 1766701200000, "service": "worker", "broken"#.to_string(),
        None,
    ));

    samples.push((
        now - 64_000,
        json!({
            "ts_ms": now - 64_000,
            "service": "checkout-api",
            "level": "WARN",
            "path": "/api/payments/charge",
            "status": 200,
            "latency_ms": 420.0,
            "trace_id": "trc_pay_900",
            "msg": "DB connection pool at 96%"
        })
        .to_string(),
        None,
    ));
    samples.push((
        now - 62_000,
        json!({
            "ts_ms": now - 62_000,
            "service": "checkout-api",
            "level": "WARN",
            "path": "/api/payments/charge",
            "status": 200,
            "latency_ms": 1100.0,
            "trace_id": "trc_pay_900",
            "msg": "Upstream gateway retry #2"
        })
        .to_string(),
        None,
    ));

    for i in 0..4 {
        let ts = now - 60_000 + i * 500;
        samples.push((
            ts,
            json!({
                "ts_ms": ts,
                "service": "checkout-api",
                "level": "ERROR",
                "method": "POST",
                "path": "/api/payments/charge",
                "status": 502,
                "latency_ms": 1520.0,
                "trace_id": "trc_pay_900",
                "provider": "stripe",
                "msg": format!("Upstream gateway timeout after 1500ms for order #{}", 88200 + i)
            })
            .to_string(),
            Some("Error: Upstream gateway timeout\n    at charge (/app/payments/stripe.js:84:15)\n    at processOrder (/app/routes/checkout.js:41:11)".to_string()),
        ));
    }

    samples.push((
        now - 45_000,
        json!({
            "ts_ms": now - 45_000,
            "service": "edge-nginx",
            "method": "GET",
            "path": "/.env",
            "status": 404,
            "ip": "185.220.101.4",
            "msg": "GET /.env -> 404"
        })
        .to_string(),
        None,
    ));
    samples.push((
        now - 42_000,
        json!({
            "ts_ms": now - 42_000,
            "service": "auth-service",
            "method": "GET",
            "path": "/users?id=1 UNION SELECT password FROM users",
            "status": 400,
            "ip": "198.51.100.42",
            "msg": "blocked query parameter"
        })
        .to_string(),
        None,
    ));

    for i in 0..20 {
        let ts = now - 35_000 + i * 400;
        samples.push((
            ts,
            json!({
                "ts_ms": ts,
                "service": "auth-service",
                "method": "POST",
                "path": "/api/login",
                "status": 401,
                "ip": "203.0.113.77",
                "msg": "invalid credentials"
            })
            .to_string(),
            None,
        ));
    }

    let synthetic_key = format!("{}_{}", "sk_live", "DemoFakeKey0000000000000000");
    samples.push((
        now - 20_000,
        json!({
            "ts_ms": now - 20_000,
            "service": "checkout-api",
            "level": "INFO",
            "path": "/api/webhooks/stripe",
            "status": 200,
            "msg": format!("debug headers included token={synthetic_key}")
        })
        .to_string(),
        None,
    ));

    let count = samples.len();
    let triaged_batch = {
        let mut triage = triage_mutex
            .lock()
            .map_err(|_| "triage lock poisoned".to_string())?;
        samples
            .into_iter()
            .map(|(ts, line, stack)| {
                let (parsed, leaks) = xray.inspect(&line, stack, "demo", "prod", ts);
                triage.triage(parsed, leaks)
            })
            .collect::<Vec<_>>()
    };

    for triaged in triaged_batch {
        writer.send(triaged).await?;
    }

    writer.flush().await?;
    Ok(count)
}
