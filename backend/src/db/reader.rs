use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

use regex::Regex;
use rusqlite::{params, types::Value, Connection};
use serde::Serialize;

use crate::alerts::{AlertHistoryRow, AlertRuleRow, WindowRuleMetrics};
use crate::config::PulseConfig;
use crate::db::open_reader_conn;
use crate::model::Lane;
use crate::query::{encode_cursor, QueryAst};
use crate::security::ApiKeyRecord;

#[derive(Debug, Clone, Serialize)]
pub struct LogRow {
    pub id: i64,
    pub ts_ms: i64,
    pub service: String,
    pub env: String,
    pub lane: String,
    pub level: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status_code: Option<i64>,
    pub latency_ms: Option<f64>,
    pub trace_id: Option<String>,
    pub fingerprint: String,
    pub message: String,
    pub stacktrace: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BugIncidentRow {
    pub fingerprint: String,
    pub service: String,
    pub level: String,
    pub sample_pattern: String,
    pub sample_message: String,
    pub sample_stacktrace: Option<String>,
    pub blackbox_json: Option<String>,
    pub occurrences: i64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub first_deploy_version: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityEventRow {
    pub service: String,
    pub attack_type: String,
    pub severity: String,
    pub ip_hash: String,
    pub path: Option<String>,
    pub sample_message: String,
    pub occurrences: i64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretLeakRow {
    pub service: String,
    pub path: String,
    pub secret_kind: String,
    pub redacted_sample: String,
    pub occurrences: i64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnomalyRow {
    pub ts_ms: i64,
    pub service: String,
    pub anomaly_kind: String,
    pub severity: String,
    pub score: f64,
    pub reason: String,
    pub path: Option<String>,
    pub sample_message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SummaryStats {
    pub total_events: i64,
    pub stored_logs: i64,
    pub noise_events: i64,
    pub bug_incidents: i64,
    pub security_events: i64,
    pub secret_leaks: i64,
    pub anomalies: i64,
    pub approx_p50_ms: f64,
    pub approx_p95_ms: f64,
    pub approx_p99_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PaginatedLogs {
    pub items: Vec<LogRow>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricBucketRow {
    pub bucket_ms: i64,
    pub total_events: i64,
    pub noise_events: i64,
    pub error_events: i64,
    pub security_events: i64,
    pub anomaly_events: i64,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsOverview {
    pub window_ms: i64,
    pub total_events: i64,
    pub noise_events: i64,
    pub error_events: i64,
    pub security_events: i64,
    pub anomaly_events: i64,
    pub error_rate_pct: f64,
    pub approx_p50_ms: f64,
    pub approx_p95_ms: f64,
    pub approx_p99_ms: f64,
    pub open_bugs: i64,
    pub secret_leaks: i64,
    pub buckets: Vec<MetricBucketRow>,
}

pub struct DbReader {
    conn: Connection,
    timeout_ms: u64,
}

impl DbReader {
    pub fn open(path: &Path, config: &PulseConfig) -> rusqlite::Result<Self> {
        let conn = open_reader_conn(path, config)?;
        Ok(Self {
            conn,
            timeout_ms: config.query_timeout_ms,
        })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    fn with_timeout<T, F>(&self, f: F) -> rusqlite::Result<T>
    where
        F: FnOnce(&Connection) -> rusqlite::Result<T>,
    {
        let start = Instant::now();
        let limit_ms = self.timeout_ms;
        self.conn.progress_handler(
            10_000,
            Some(move || start.elapsed().as_millis() > u128::from(limit_ms)),
        );
        let result = f(&self.conn);
        self.conn.progress_handler(0, None::<fn() -> bool>);
        result
    }

    pub fn search_fts(
        &self,
        query_text: &str,
        lane: Option<Lane>,
        service: Option<&str>,
        limit: usize,
    ) -> rusqlite::Result<Vec<LogRow>> {
        let safe_limit = limit.clamp(1, 200) as i64;
        let sanitized = sanitize_fts_query(query_text);

        self.with_timeout(|conn| {
            let mut sql = String::from(
                "
                SELECT l.id, l.ts_ms, l.service, l.env, l.lane, l.level,
                       l.method, l.path, l.status_code, l.latency_ms,
                       l.trace_id, l.fingerprint, l.message, l.stacktrace, l.metadata_json
                FROM logs l
                ",
            );

            let mut conditions: Vec<String> = Vec::new();
            let mut bind_values: Vec<Value> = Vec::new();

            if !sanitized.is_empty() {
                sql.push_str(" JOIN logs_fts f ON f.rowid = l.id ");
                bind_values.push(Value::Text(sanitized));
                conditions.push(format!("logs_fts MATCH ?{}", bind_values.len()));
            }
            if let Some(l) = lane {
                bind_values.push(Value::Text(l.as_str().to_string()));
                conditions.push(format!("l.lane = ?{}", bind_values.len()));
            }
            if let Some(svc) = service {
                bind_values.push(Value::Text(svc.to_string()));
                conditions.push(format!("l.service = ?{}", bind_values.len()));
            }

            if !conditions.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&conditions.join(" AND "));
            }

            bind_values.push(Value::Integer(safe_limit));
            sql.push_str(&format!(
                " ORDER BY l.ts_ms DESC, l.id DESC LIMIT ?{}",
                bind_values.len()
            ));

            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(bind_values), map_log_row)?;
            rows.collect()
        })
    }

    pub fn search_by_json_field(
        &self,
        json_path: &str,
        expected_value: &str,
        limit: usize,
    ) -> rusqlite::Result<Vec<LogRow>> {
        if !json_field_regex().is_match(json_path) {
            return Err(rusqlite::Error::InvalidParameterName(format!(
                "invalid json field path: {json_path}"
            )));
        }
        let safe_limit = limit.clamp(1, 200) as i64;
        let full_path = format!("$.{json_path}");

        self.with_timeout(|conn| {
            let mut stmt = conn.prepare(
                "
                SELECT id, ts_ms, service, env, lane, level,
                       method, path, status_code, latency_ms,
                       trace_id, fingerprint, message, stacktrace, metadata_json
                FROM logs
                WHERE metadata_json IS NOT NULL
                  AND CAST(json_extract(metadata_json, ?1) AS TEXT) = ?2
                ORDER BY ts_ms DESC, id DESC
                LIMIT ?3
                ",
            )?;
            let rows =
                stmt.query_map(params![full_path, expected_value, safe_limit], map_log_row)?;
            rows.collect()
        })
    }

    pub fn list_bug_incidents(&self, limit: usize) -> rusqlite::Result<Vec<BugIncidentRow>> {
        let safe_limit = limit.clamp(1, 200) as i64;
        self.with_timeout(|conn| {
            let mut stmt = conn.prepare(
                "
                SELECT fingerprint, service, level, sample_pattern, sample_message,
                       sample_stacktrace, blackbox_json, occurrences, first_seen_ms,
                       last_seen_ms, first_deploy_version, status
                FROM bug_incidents
                ORDER BY occurrences DESC, last_seen_ms DESC
                LIMIT ?1
                ",
            )?;
            let rows = stmt.query_map(params![safe_limit], |row| {
                Ok(BugIncidentRow {
                    fingerprint: row.get(0)?,
                    service: row.get(1)?,
                    level: row.get(2)?,
                    sample_pattern: row.get(3)?,
                    sample_message: row.get(4)?,
                    sample_stacktrace: row.get(5)?,
                    blackbox_json: row.get(6)?,
                    occurrences: row.get(7)?,
                    first_seen_ms: row.get(8)?,
                    last_seen_ms: row.get(9)?,
                    first_deploy_version: row.get(10)?,
                    status: row.get(11)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn list_security_events(&self, limit: usize) -> rusqlite::Result<Vec<SecurityEventRow>> {
        let safe_limit = limit.clamp(1, 200) as i64;
        self.with_timeout(|conn| {
            let mut stmt = conn.prepare(
                "
                SELECT service, attack_type, severity, ip_hash, path,
                       sample_message, occurrences, first_seen_ms, last_seen_ms
                FROM security_events
                ORDER BY occurrences DESC, last_seen_ms DESC
                LIMIT ?1
                ",
            )?;
            let rows = stmt.query_map(params![safe_limit], |row| {
                Ok(SecurityEventRow {
                    service: row.get(0)?,
                    attack_type: row.get(1)?,
                    severity: row.get(2)?,
                    ip_hash: row.get(3)?,
                    path: row.get(4)?,
                    sample_message: row.get(5)?,
                    occurrences: row.get(6)?,
                    first_seen_ms: row.get(7)?,
                    last_seen_ms: row.get(8)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn list_secret_leaks(&self, limit: usize) -> rusqlite::Result<Vec<SecretLeakRow>> {
        let safe_limit = limit.clamp(1, 200) as i64;
        self.with_timeout(|conn| {
            let mut stmt = conn.prepare(
                "
                SELECT service, path, secret_kind, redacted_sample,
                       occurrences, first_seen_ms, last_seen_ms
                FROM secret_leaks
                ORDER BY occurrences DESC, last_seen_ms DESC
                LIMIT ?1
                ",
            )?;
            let rows = stmt.query_map(params![safe_limit], |row| {
                Ok(SecretLeakRow {
                    service: row.get(0)?,
                    path: row.get(1)?,
                    secret_kind: row.get(2)?,
                    redacted_sample: row.get(3)?,
                    occurrences: row.get(4)?,
                    first_seen_ms: row.get(5)?,
                    last_seen_ms: row.get(6)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn list_anomalies(&self, limit: usize) -> rusqlite::Result<Vec<AnomalyRow>> {
        let safe_limit = limit.clamp(1, 200) as i64;
        self.with_timeout(|conn| {
            let mut stmt = conn.prepare(
                "
                SELECT ts_ms, service, anomaly_kind, severity, score, reason, path, sample_message
                FROM anomalies
                ORDER BY ts_ms DESC
                LIMIT ?1
                ",
            )?;
            let rows = stmt.query_map(params![safe_limit], |row| {
                Ok(AnomalyRow {
                    ts_ms: row.get(0)?,
                    service: row.get(1)?,
                    anomaly_kind: row.get(2)?,
                    severity: row.get(3)?,
                    score: row.get(4)?,
                    reason: row.get(5)?,
                    path: row.get(6)?,
                    sample_message: row.get(7)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn query_logs(
        &self,
        ast: &QueryAst,
        from_ms: Option<i64>,
        to_ms: Option<i64>,
        cursor: Option<(i64, i64)>,
        limit: usize,
    ) -> rusqlite::Result<PaginatedLogs> {
        let safe_limit = limit.clamp(1, 500);
        let fetch_limit = (safe_limit + 1) as i64;
        let (uses_fts, where_sql, mut values) = ast.to_sql_parts(from_ms, to_ms, cursor);

        self.with_timeout(|conn| {
            let mut sql = String::from(
                "
                SELECT l.id, l.ts_ms, l.service, l.env, l.lane, l.level,
                       l.method, l.path, l.status_code, l.latency_ms,
                       l.trace_id, l.fingerprint, l.message, l.stacktrace, l.metadata_json
                FROM logs l
                ",
            );
            if uses_fts {
                sql.push_str(" JOIN logs_fts f ON f.rowid = l.id ");
            }
            if !where_sql.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&where_sql);
            }
            values.push(Value::Integer(fetch_limit));
            sql.push_str(&format!(
                " ORDER BY l.ts_ms DESC, l.id DESC LIMIT ?{}",
                values.len()
            ));

            let mut stmt = conn.prepare(&sql)?;
            let mut items: Vec<LogRow> = stmt
                .query_map(rusqlite::params_from_iter(values), map_log_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let next_cursor = if items.len() > safe_limit {
                items.truncate(safe_limit);
                items.last().map(|last| encode_cursor(last.ts_ms, last.id))
            } else {
                None
            };

            Ok(PaginatedLogs { items, next_cursor })
        })
    }

    pub fn list_api_keys(&self) -> rusqlite::Result<Vec<ApiKeyRecord>> {
        self.with_timeout(|conn| {
            let mut stmt = conn.prepare(
                "
                SELECT id, name, key_prefix, scopes, created_at_ms, revoked_at_ms
                FROM api_keys
                ORDER BY created_at_ms DESC
                ",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(ApiKeyRecord {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    key_prefix: row.get(2)?,
                    scopes: row.get(3)?,
                    created_at_ms: row.get(4)?,
                    revoked_at_ms: row.get(5)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn quick_check_ok(&self) -> rusqlite::Result<bool> {
        self.with_timeout(|conn| {
            let result: String = conn.query_row("PRAGMA quick_check(1);", [], |row| row.get(0))?;
            Ok(result.eq_ignore_ascii_case("ok"))
        })
    }

    pub fn metrics_overview(
        &self,
        window_ms: i64,
        now_ms: i64,
    ) -> rusqlite::Result<MetricsOverview> {
        let min_bucket = now_ms.saturating_sub(window_ms);
        self.with_timeout(|conn| {
            let (
                total_events,
                noise_events,
                error_events,
                security_events,
                anomaly_events,
                b50,
                b150,
                b500,
                b1500,
                binf,
            ): (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64) = conn.query_row(
                "
                SELECT
                    COALESCE(SUM(total_events), 0),
                    COALESCE(SUM(noise_events), 0),
                    COALESCE(SUM(error_events), 0),
                    COALESCE(SUM(security_events), 0),
                    COALESCE(SUM(anomaly_events), 0),
                    COALESCE(SUM(lat_b50), 0),
                    COALESCE(SUM(lat_b150), 0),
                    COALESCE(SUM(lat_b500), 0),
                    COALESCE(SUM(lat_b1500), 0),
                    COALESCE(SUM(lat_binf), 0)
                FROM metrics_1m
                WHERE bucket_ms >= ?1
                ",
                params![min_bucket],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                        row.get(9)?,
                    ))
                },
            )?;

            let open_bugs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM bug_incidents WHERE status = 'open'",
                [],
                |row| row.get(0),
            )?;
            let secret_leaks: i64 = conn.query_row(
                "SELECT COALESCE(SUM(occurrences), 0) FROM secret_leaks",
                [],
                |row| row.get(0),
            )?;

            let mut stmt = conn.prepare(
                "
                SELECT
                    bucket_ms,
                    SUM(total_events),
                    SUM(noise_events),
                    SUM(error_events),
                    SUM(security_events),
                    SUM(anomaly_events),
                    SUM(lat_sum_ms),
                    SUM(lat_count)
                FROM metrics_1m
                WHERE bucket_ms >= ?1
                GROUP BY bucket_ms
                ORDER BY bucket_ms ASC
                ",
            )?;
            let buckets: Vec<MetricBucketRow> = stmt
                .query_map(params![min_bucket], |row| {
                    let sum_ms: f64 = row.get(6)?;
                    let cnt: i64 = row.get(7)?;
                    Ok(MetricBucketRow {
                        bucket_ms: row.get(0)?,
                        total_events: row.get(1)?,
                        noise_events: row.get(2)?,
                        error_events: row.get(3)?,
                        security_events: row.get(4)?,
                        anomaly_events: row.get(5)?,
                        avg_latency_ms: if cnt > 0 { sum_ms / cnt as f64 } else { 0.0 },
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let lat_buckets = [b50, b150, b500, b1500, binf];
            let error_rate_pct = if total_events > 0 {
                (error_events as f64 / total_events as f64) * 100.0
            } else {
                0.0
            };

            Ok(MetricsOverview {
                window_ms,
                total_events,
                noise_events,
                error_events,
                security_events,
                anomaly_events,
                error_rate_pct,
                approx_p50_ms: approx_percentile_from_buckets(&lat_buckets, 0.50),
                approx_p95_ms: approx_percentile_from_buckets(&lat_buckets, 0.95),
                approx_p99_ms: approx_percentile_from_buckets(&lat_buckets, 0.99),
                open_bugs,
                secret_leaks,
                buckets,
            })
        })
    }

    pub fn list_alert_rules(&self) -> rusqlite::Result<Vec<AlertRuleRow>> {
        self.with_timeout(|conn| {
            let mut stmt = conn.prepare(
                "
                SELECT id, name, service, condition_type, threshold, window_sec,
                       cooldown_sec, webhook_url, enabled, last_fired_ms
                FROM alert_rules
                ORDER BY name ASC
                ",
            )?;
            let rows = stmt.query_map([], map_alert_rule_row)?;
            rows.collect()
        })
    }

    pub fn get_alert_rule(&self, id: &str) -> rusqlite::Result<Option<AlertRuleRow>> {
        self.with_timeout(|conn| {
            let mut stmt = conn.prepare(
                "
                SELECT id, name, service, condition_type, threshold, window_sec,
                       cooldown_sec, webhook_url, enabled, last_fired_ms
                FROM alert_rules
                WHERE id = ?1
                ",
            )?;
            let mut rows = stmt.query_map(params![id], map_alert_rule_row)?;
            match rows.next() {
                Some(r) => Ok(Some(r?)),
                None => Ok(None),
            }
        })
    }

    pub fn list_alert_history(&self, limit: usize) -> rusqlite::Result<Vec<AlertHistoryRow>> {
        let safe_limit = limit.clamp(1, 200) as i64;
        self.with_timeout(|conn| {
            let mut stmt = conn.prepare(
                "
                SELECT id, rule_id, ts_ms, severity, summary, payload_json, delivered, error_msg
                FROM alert_history
                ORDER BY ts_ms DESC, id DESC
                LIMIT ?1
                ",
            )?;
            let rows = stmt.query_map(params![safe_limit], |row| {
                Ok(AlertHistoryRow {
                    id: row.get(0)?,
                    rule_id: row.get(1)?,
                    ts_ms: row.get(2)?,
                    severity: row.get(3)?,
                    summary: row.get(4)?,
                    payload_json: row.get(5)?,
                    delivered: row.get::<_, i64>(6)? != 0,
                    error_msg: row.get(7)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn window_rule_metrics(
        &self,
        service: Option<&str>,
        since_ms: i64,
    ) -> rusqlite::Result<WindowRuleMetrics> {
        let min_bucket = (since_ms / 60_000) * 60_000;
        self.with_timeout(|conn| {
            let (total_events, error_events, security_events, b50, b150, b500, b1500, binf): (
                i64,
                i64,
                i64,
                i64,
                i64,
                i64,
                i64,
                i64,
            ) = if let Some(svc) = service {
                conn.query_row(
                    "
                    SELECT
                        COALESCE(SUM(total_events), 0),
                        COALESCE(SUM(error_events), 0),
                        COALESCE(SUM(security_events), 0),
                        COALESCE(SUM(lat_b50), 0),
                        COALESCE(SUM(lat_b150), 0),
                        COALESCE(SUM(lat_b500), 0),
                        COALESCE(SUM(lat_b1500), 0),
                        COALESCE(SUM(lat_binf), 0)
                    FROM metrics_1m
                    WHERE bucket_ms >= ?1 AND service = ?2
                    ",
                    params![min_bucket, svc],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                        ))
                    },
                )?
            } else {
                conn.query_row(
                    "
                    SELECT
                        COALESCE(SUM(total_events), 0),
                        COALESCE(SUM(error_events), 0),
                        COALESCE(SUM(security_events), 0),
                        COALESCE(SUM(lat_b50), 0),
                        COALESCE(SUM(lat_b150), 0),
                        COALESCE(SUM(lat_b500), 0),
                        COALESCE(SUM(lat_b1500), 0),
                        COALESCE(SUM(lat_binf), 0)
                    FROM metrics_1m
                    WHERE bucket_ms >= ?1
                    ",
                    params![min_bucket],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                        ))
                    },
                )?
            };

            let recent_leaks: i64 = if let Some(svc) = service {
                conn.query_row(
                    "SELECT COUNT(*) FROM secret_leaks WHERE service = ?1 AND last_seen_ms >= ?2",
                    params![svc, since_ms],
                    |row| row.get(0),
                )?
            } else {
                conn.query_row(
                    "SELECT COUNT(*) FROM secret_leaks WHERE last_seen_ms >= ?1",
                    params![since_ms],
                    |row| row.get(0),
                )?
            };

            let lat_buckets = [b50, b150, b500, b1500, binf];
            Ok(WindowRuleMetrics {
                total_events,
                error_events,
                security_events,
                approx_p95_ms: approx_percentile_from_buckets(&lat_buckets, 0.95),
                recent_leaks,
            })
        })
    }

    pub fn get_summary_stats(&self) -> rusqlite::Result<SummaryStats> {
        self.with_timeout(|conn| {
            let (total_events, noise_events, b50, b150, b500, b1500, binf): (
                i64,
                i64,
                i64,
                i64,
                i64,
                i64,
                i64,
            ) = conn.query_row(
                "
                SELECT
                    COALESCE(SUM(total_events), 0),
                    COALESCE(SUM(noise_events), 0),
                    COALESCE(SUM(lat_b50), 0),
                    COALESCE(SUM(lat_b150), 0),
                    COALESCE(SUM(lat_b500), 0),
                    COALESCE(SUM(lat_b1500), 0),
                    COALESCE(SUM(lat_binf), 0)
                FROM metrics_1m
                ",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )?;

            let stored_logs: i64 =
                conn.query_row("SELECT COUNT(*) FROM logs", [], |row| row.get(0))?;
            let bug_incidents: i64 =
                conn.query_row("SELECT COUNT(*) FROM bug_incidents", [], |row| row.get(0))?;
            let security_events: i64 = conn.query_row(
                "SELECT COALESCE(SUM(occurrences), 0) FROM security_events",
                [],
                |row| row.get(0),
            )?;
            let secret_leaks: i64 = conn.query_row(
                "SELECT COALESCE(SUM(occurrences), 0) FROM secret_leaks",
                [],
                |row| row.get(0),
            )?;
            let anomalies: i64 =
                conn.query_row("SELECT COUNT(*) FROM anomalies", [], |row| row.get(0))?;

            let buckets = [b50, b150, b500, b1500, binf];
            let approx_p50_ms = approx_percentile_from_buckets(&buckets, 0.50);
            let approx_p95_ms = approx_percentile_from_buckets(&buckets, 0.95);
            let approx_p99_ms = approx_percentile_from_buckets(&buckets, 0.99);

            Ok(SummaryStats {
                total_events,
                stored_logs,
                noise_events,
                bug_incidents,
                security_events,
                secret_leaks,
                anomalies,
                approx_p50_ms,
                approx_p95_ms,
                approx_p99_ms,
            })
        })
    }
}

pub fn approx_percentile_from_buckets(buckets: &[i64; 5], quantile: f64) -> f64 {
    const BOUNDS: [f64; 5] = [50.0, 150.0, 500.0, 1500.0, 3000.0];
    let total: i64 = buckets.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let target = ((total as f64) * quantile).ceil() as i64;
    let mut cumulative = 0i64;
    for (idx, count) in buckets.iter().enumerate() {
        cumulative += count;
        if cumulative >= target {
            return BOUNDS[idx];
        }
    }
    BOUNDS[4]
}

fn sanitize_fts_query(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Quote literal phrase cleanly so reserved FTS5 operators (NOT, NEAR, :, -, *) cannot inject syntax errors
    let escaped = trimmed.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

fn map_log_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LogRow> {
    Ok(LogRow {
        id: row.get(0)?,
        ts_ms: row.get(1)?,
        service: row.get(2)?,
        env: row.get(3)?,
        lane: row.get(4)?,
        level: row.get(5)?,
        method: row.get(6)?,
        path: row.get(7)?,
        status_code: row.get(8)?,
        latency_ms: row.get(9)?,
        trace_id: row.get(10)?,
        fingerprint: row.get(11)?,
        message: row.get(12)?,
        stacktrace: row.get(13)?,
        metadata_json: row.get(14)?,
    })
}

fn map_alert_rule_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AlertRuleRow> {
    Ok(AlertRuleRow {
        id: row.get(0)?,
        name: row.get(1)?,
        service: row.get(2)?,
        condition_type: row.get(3)?,
        threshold: row.get(4)?,
        window_sec: row.get(5)?,
        cooldown_sec: row.get(6)?,
        webhook_url: row.get(7)?,
        enabled: row.get::<_, i64>(8)? != 0,
        last_fired_ms: row.get(9)?,
    })
}

fn json_field_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_.]+$").expect("valid json field regex"))
}
