use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

use regex::Regex;
use rusqlite::{params, types::Value, Connection};

use crate::config::PulseConfig;
use crate::db::open_reader_conn;
use crate::model::Lane;

#[derive(Debug, Clone)]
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

#[derive(Debug, Clone)]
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

#[derive(Debug, Clone)]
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

#[derive(Debug, Clone)]
pub struct SecretLeakRow {
    pub service: String,
    pub path: String,
    pub secret_kind: String,
    pub redacted_sample: String,
    pub occurrences: i64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone)]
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

#[derive(Debug, Clone, Default)]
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

fn json_field_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_.]+$").expect("valid json field regex"))
}
