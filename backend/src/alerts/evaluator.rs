use std::path::Path;

use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::alerts::channels::{deliver_notification, AlertNotification};
use crate::config::PulseConfig;
use crate::db::{AsyncWriterHandle, DbReader};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRuleRow {
    pub id: String,
    pub name: String,
    pub service: Option<String>,
    pub condition_type: String,
    pub threshold: f64,
    pub window_sec: i64,
    pub cooldown_sec: i64,
    pub webhook_url: String,
    pub enabled: bool,
    pub last_fired_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertHistoryRow {
    pub id: i64,
    pub rule_id: String,
    pub ts_ms: i64,
    pub severity: String,
    pub summary: String,
    pub payload_json: String,
    pub delivered: bool,
    pub error_msg: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct WindowRuleMetrics {
    pub total_events: i64,
    pub error_events: i64,
    pub security_events: i64,
    pub approx_p95_ms: f64,
    pub recent_leaks: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyDigest {
    pub window_hours: u32,
    pub total_events: i64,
    pub noise_events: i64,
    pub noise_pct: f64,
    pub error_events: i64,
    pub open_bugs: i64,
    pub security_events: i64,
    pub secret_leaks: i64,
    pub anomalies: i64,
    pub approx_p95_ms: f64,
    pub top_bug: Option<String>,
    pub summary_text: String,
}

pub async fn evaluate_rules_once(
    db_path: &Path,
    config: &PulseConfig,
    writer: &AsyncWriterHandle,
    client: &Client,
    now_ms: i64,
) -> Result<usize, String> {
    let db_path_owned = db_path.to_path_buf();
    let cfg_clone = config.clone();

    let evaluations = tokio::task::spawn_blocking(
        move || -> Result<Vec<(AlertRuleRow, String, String)>, String> {
            let reader = DbReader::open(&db_path_owned, &cfg_clone).map_err(|e| e.to_string())?;
            let rules = reader.list_alert_rules().map_err(|e| e.to_string())?;
            let mut triggered = Vec::new();

            for rule in rules {
                if !rule.enabled {
                    continue;
                }
                if let Some(last) = rule.last_fired_ms {
                    if now_ms.saturating_sub(last) < rule.cooldown_sec.max(1) * 1000 {
                        continue;
                    }
                }
                let since_ms = now_ms.saturating_sub(rule.window_sec.max(10) * 1000);
                let metrics = reader
                    .window_rule_metrics(rule.service.as_deref(), since_ms)
                    .map_err(|e| e.to_string())?;

                if let Some((severity, summary)) = check_condition(&rule, &metrics) {
                    triggered.push((rule, severity.to_string(), summary));
                }
            }
            Ok(triggered)
        },
    )
    .await
    .map_err(|e| e.to_string())??;

    let mut fired_count = 0usize;
    for (rule, severity, summary) in evaluations {
        let service_label = rule.service.clone().unwrap_or_else(|| "all".to_string());
        let notif = AlertNotification {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            service: service_label,
            severity: severity.clone(),
            title: rule.name.clone(),
            summary: summary.clone(),
            ts_ms: now_ms,
        };

        let (delivered, payload_json, error_msg) = match deliver_notification(
            client,
            &rule.webhook_url,
            &config.webhook_secret,
            &notif,
            config.allow_private_webhooks,
        )
        .await
        {
            Ok(payload) => (true, payload, None),
            Err(err) => {
                let fallback = serde_json::to_string(&notif).unwrap_or_else(|_| "{}".to_string());
                (false, fallback, Some(err))
            }
        };

        let _ = writer
            .record_alert_delivery(crate::db::AlertDeliveryRecord {
                rule_id: rule.id,
                ts_ms: now_ms,
                severity,
                summary,
                payload_json,
                delivered,
                error_msg,
                update_last_fired: true,
            })
            .await;
        fired_count += 1;
    }

    Ok(fired_count)
}

fn check_condition(rule: &AlertRuleRow, m: &WindowRuleMetrics) -> Option<(&'static str, String)> {
    match rule.condition_type.as_str() {
        "error_rate" => {
            if m.total_events == 0 {
                return None;
            }
            let rate = (m.error_events as f64 / m.total_events as f64) * 100.0;
            if rate >= rule.threshold {
                Some((
                    "HIGH",
                    format!(
                        "Error rate {:.1}% ({}/{}) >= {:.1}% in {}s",
                        rate, m.error_events, m.total_events, rule.threshold, rule.window_sec
                    ),
                ))
            } else {
                None
            }
        }
        "error_count" | "status_count" => {
            if (m.error_events as f64) >= rule.threshold {
                Some((
                    "HIGH",
                    format!(
                        "{} errors >= {:.0} in {}s",
                        m.error_events, rule.threshold, rule.window_sec
                    ),
                ))
            } else {
                None
            }
        }
        "latency_p95" => {
            if m.approx_p95_ms >= rule.threshold {
                Some((
                    "HIGH",
                    format!(
                        "Approx p95 latency {:.0}ms >= {:.0}ms in {}s",
                        m.approx_p95_ms, rule.threshold, rule.window_sec
                    ),
                ))
            } else {
                None
            }
        }
        "security_count" => {
            if (m.security_events as f64) >= rule.threshold {
                Some((
                    "CRITICAL",
                    format!(
                        "{} security events >= {:.0} in {}s",
                        m.security_events, rule.threshold, rule.window_sec
                    ),
                ))
            } else {
                None
            }
        }
        "secret_leak" => {
            if (m.recent_leaks as f64) >= rule.threshold {
                Some((
                    "CRITICAL",
                    format!(
                        "{} secret leak findings >= {:.0} in {}s",
                        m.recent_leaks, rule.threshold, rule.window_sec
                    ),
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn compute_daily_digest(reader: &DbReader, now_ms: i64) -> rusqlite::Result<DailyDigest> {
    let window_ms = 24 * 60 * 60 * 1000;
    let overview = reader.metrics_overview(window_ms, now_ms)?;
    let bugs = reader.list_bug_incidents(1)?;
    let top_bug = bugs
        .first()
        .map(|b| format!("{} x{}: {}", b.service, b.occurrences, b.sample_message));

    let noise_pct = if overview.total_events > 0 {
        (overview.noise_events as f64 / overview.total_events as f64) * 100.0
    } else {
        0.0
    };

    let summary_text = format!(
        "24h Digest: {} events ({:.1}% noise filtered) | {} errors | {} open bugs | {} security | {} secret leaks | {} anomalies | p95 ~{:.0}ms",
        overview.total_events,
        noise_pct,
        overview.error_events,
        overview.open_bugs,
        overview.security_events,
        overview.secret_leaks,
        overview.anomaly_events,
        overview.approx_p95_ms
    );

    Ok(DailyDigest {
        window_hours: 24,
        total_events: overview.total_events,
        noise_events: overview.noise_events,
        noise_pct,
        error_events: overview.error_events,
        open_bugs: overview.open_bugs,
        security_events: overview.security_events,
        secret_leaks: overview.secret_leaks,
        anomalies: overview.anomaly_events,
        approx_p95_ms: overview.approx_p95_ms,
        top_bug,
        summary_text,
    })
}
